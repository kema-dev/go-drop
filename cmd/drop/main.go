// Copyright 2026 kema-org
// SPDX-License-Identifier: MPL-2.0

// Command drop is a tiny drop box: browse and download files, upload
// files, paste text and copy text files to the clipboard, all from simple HTTP.
//
// Configuration is read from the environment:
//
//	DIR         directory to share (default /data), created if missing
//	ADDR        listen address (default :8000, dual-stack IPv4/IPv6)
//	TLS_CERT    PEM certificate file, serves HTTPS together with TLS_KEY
//	TLS_KEY     PEM private key file of TLS_CERT
//	TOKEN       password, empty (default) disables authentication
//	MAX_UPLOAD  maximum size of one upload in bytes (default 1 GiB)
//
// With TLS_CERT and TLS_KEY, HTTPS is served, with neither, plain HTTP. Setting
// only one is an error. The files are read once at start, restart to pick up a
// renewed certificate. A self-signed one can be generated with:
//
//	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
//		-days 365 -subj /CN=drop \
//		-addext subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1 \
//		-keyout key.pem -out cert.pem
//
// With a TOKEN, every request needs HTTP basic authentication: the user name is
// ignored, the token is the password.
// Without a TOKEN, anyone reaching the server can read, upload and delete files.
// Over HTTPS, a successful login also sets a 30-day cookie.
// A token can be generated with:
//
//	openssl rand -hex 32
//
// It is recommended to always provide a valid certificate key pair and
// a strong token.
//
// Cross-origin writes from browsers are always rejected.
//
// # Usage
//
// From a browser, open one of the URLs logged at start. With a TOKEN, leave
// the user name empty and enter the token as password. The page uploads files,
// saves pasted text as a text file, and lists the shared files: the name opens
// the file in the browser, with a link to download, delete or, for small text
// files, copy each of them to the clipboard.
//
// From a shell, with -k only needed for a self-signed certificate, -u only
// with a TOKEN, and http instead of https without TLS:
//
//	# Upload a file, it is never overwritten: a name clash gets a -N suffix.
//	curl -k -u :$TOKEN -T file.txt https://host:8000/up/file.txt
//
//	# Save the standard input as a text file.
//	echo hello | curl -k -u :$TOKEN --data-binary @- https://host:8000/paste
//
//	# Download a file.
//	curl -k -u :$TOKEN -OJ https://host:8000/f/file.txt
//
//	# Delete a file.
//	curl -k -u :$TOKEN -X DELETE https://host:8000/f/file.txt
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// server shares one directory. The [os.Root] guarantees that no request can
// escape it, even through symlinks, on top of the name validation.
type server struct {
	root      *os.Root
	maxUpload int64
}

// entry is one file row on the index page.
type entry struct {
	Name string
	Href string
	Size string
	Copy bool
	mod  time.Time
}

const (
	defaultMaxPaste      = 10 << 20
	defaultMaxUpload     = 1 << 30
	defaultMaxCopy       = 1 << 20
	defaultMaxCollisions = 100
	defaultDir           = "/data"
	defaultAddr          = ":8000"
	pageCSP              = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; " +
		"img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	fileCSP    = "default-src 'none'; sandbox"
	cookieName = "__Host-Http-drop-session"
)

var (
	errBadName           = errors.New("invalid file name")
	errBadMaxUpload      = errors.New("maximum upload size must be positive")
	errTooManyCollisions = errors.New("too many files with the same name")
	errEmptyPaste        = errors.New("empty paste")
	errPartialTLS        = errors.New("TLS_CERT and TLS_KEY must be set together")

	pageTemplate = template.Must(template.New("page").Parse(pageHTML))
)

func main() {
	err := run()
	if err != nil {
		slog.Error("running", slog.Any("err", err))
		os.Exit(1)
	}
}

func run() error {
	dir := getenv("DIR", defaultDir)
	addr := getenv("ADDR", defaultAddr)

	certFile, keyFile := os.Getenv("TLS_CERT"), os.Getenv("TLS_KEY")
	useTLS := certFile != "" || keyFile != ""

	if useTLS && (certFile == "" || keyFile == "") {
		return errPartialTLS
	}

	maxUpload, err := newMaxUpload()
	if err != nil {
		return err
	}

	root, err := openRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()

	s := &server{root: root, maxUpload: maxUpload}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("GET /f/{name}", s.download)
	mux.HandleFunc("DELETE /f/{name}", s.remove)
	mux.HandleFunc("PUT /up/{name}", s.upload)
	mux.HandleFunc("POST /paste", s.paste)

	token := strings.TrimSpace(os.Getenv("TOKEN"))
	handler := http.Handler(mux)

	if token != "" {
		handler = auth(token, handler)
	}

	attrs := []any{slog.String("dir", dir), slog.Bool("tls", useTLS), slog.Bool("auth", token != "")}

	cop := http.NewCrossOriginProtection()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var lc net.ListenConfig

	// "tcp" with an empty host listens on both IPv4 and IPv6 when available.
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listening on %q: %w", addr, err)
	}

	srv := &http.Server{
		Handler:           secure(cop.Handler(handler)),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelInfo),
	}

	if useTLS {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	}

	go func() {
		<-ctx.Done()

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)

		defer cancel()

		shutdownErr := srv.Shutdown(shutdownCtx)
		if shutdownErr != nil {
			slog.Error("shutting down", slog.Any("err", shutdownErr))
		}
	}()

	slog.Info("serving", append(attrs, slog.String("addr", ln.Addr().String()))...)

	if useTLS {
		err = srv.ServeTLS(ln, certFile, keyFile)
	} else {
		err = srv.Serve(ln)
	}

	if !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serving: %w", err)
	}

	return nil
}

func getenv(key, fallback string) string {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}

	return v
}

// secure sets the headers shared by every response. Handlers may override the
// Content-Security-Policy for responses that need a stricter one.
func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", pageCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")

		next.ServeHTTP(w, r)
	})
}

// auth requires the token as the basic auth password or as the cookie it
// sets after a successful login, the user name is ignored.
func auth(token string, next http.Handler) http.Handler {
	want := sha256.Sum256([]byte(token))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pass, ok := r.BasicAuth()

		if !ok {
			c, err := r.Cookie(cookieName)
			if err == nil {
				pass, ok = c.Value, true
			}
		}

		got := sha256.Sum256([]byte(pass))

		if !ok || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="drop", charset="UTF-8"`)
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)

			return
		}

		if r.TLS != nil {
			http.SetCookie(w, &http.Cookie{
				Name:     cookieName,
				Value:    pass,
				Path:     "/",
				MaxAge:   30 * 24 * 3600,
				HttpOnly: true,
				Secure:   true,
				SameSite: http.SameSiteLaxMode,
			})
		}

		next.ServeHTTP(w, r)
	})
}

// openRoot opens dir, creating it first only when it does not exist.
func openRoot(dir string) (*os.Root, error) {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		err = os.MkdirAll(dir, 0o700)
		if err != nil {
			return nil, fmt.Errorf("creating %q: %w", dir, err)
		}

		root, err = os.OpenRoot(dir)
	}

	if err != nil {
		return nil, fmt.Errorf("opening root %q: %w", dir, err)
	}

	return root, nil
}

// newMaxUpload returns the upload size limit from MAX_UPLOAD, in bytes.
func newMaxUpload() (int64, error) {
	raw := getenv("MAX_UPLOAD", strconv.FormatInt(defaultMaxUpload, 10))

	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parsing MAX_UPLOAD %q: %w", raw, err)
	}

	if n <= 0 {
		return 0, fmt.Errorf("checking MAX_UPLOAD %d: %w", n, errBadMaxUpload)
	}

	return n, nil
}

// cleanName reduces an untrusted name to a plain file name. Dotfiles are
// allowed, only the directory entries "." and ".." are refused.
func cleanName(raw string) (string, error) {
	name := path.Base(raw)
	if name == "/" || name == "." || name == ".." || len(name) > 200 || !utf8.ValidString(name) {
		return "", errBadName
	}

	for _, r := range name {
		if !unicode.IsPrint(r) {
			return "", errBadName
		}
	}

	return name, nil
}

// createUnique creates a new file, appending -N to the name on collision so
// that nothing is ever overwritten. O_EXCL makes this race-free.
func (s *server) createUnique(name string) (*os.File, string, error) {
	ext := filepath.Ext(name)
	if ext == name {
		ext = ""
	}

	stem := strings.TrimSuffix(name, ext)

	for i := range defaultMaxCollisions {
		candidate := name
		if i > 0 {
			candidate = fmt.Sprintf("%s-%d%s", stem, i, ext)
		}

		f, err := s.root.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}

		if err != nil {
			return nil, "", fmt.Errorf("creating %q: %w", candidate, err)
		}

		return f, candidate, nil
	}

	return nil, "", errTooManyCollisions
}

// list returns the regular files of the shared directory, newest first.
func (s *server) list() ([]entry, error) {
	dirEntries, err := fs.ReadDir(s.root.FS(), ".")
	if err != nil {
		return nil, fmt.Errorf("reading directory: %w", err)
	}

	var entries []entry

	for _, d := range dirEntries {
		if !d.Type().IsRegular() {
			continue
		}

		info, err := d.Info()
		if err != nil {
			slog.Warn("skipping file", slog.String("name", d.Name()), slog.Any("err", err))

			continue
		}

		entries = append(entries, entry{
			Name: d.Name(),
			Href: url.PathEscape(d.Name()),
			Size: humanSize(info.Size()),
			Copy: info.Size() <= defaultMaxCopy,
			mod:  info.ModTime(),
		})
	}

	slices.SortFunc(entries, func(a, b entry) int { return b.mod.Compare(a.mod) })

	return entries, nil
}

func humanSize(n int64) string {
	const unit = 1024

	if n < unit {
		return fmt.Sprintf("%d B", n)
	}

	size := float64(n)
	for _, suffix := range []string{"KiB", "MiB", "GiB", "TiB"} {
		size /= unit
		if size < unit || suffix == "TiB" {
			return fmt.Sprintf("%.1f %s", size, suffix)
		}
	}

	return ""
}

func (s *server) index(w http.ResponseWriter, _ *http.Request) {
	entries, err := s.list()
	if err != nil {
		slog.Error("listing", slog.Any("err", err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	err = pageTemplate.Execute(w, entries)
	if err != nil {
		slog.Error("rendering page", slog.Any("err", err))
	}
}

// download serves a file as an attachment, or inline with ?v=1. The content
// type of an inline view comes from the extension, then from sniffing, and
// the response is sandboxed so an uploaded HTML or SVG file cannot run
// scripts. Range requests are supported, so interrupted downloads can resume.
func (s *server) download(w http.ResponseWriter, r *http.Request) {
	name, err := cleanName(r.PathValue("name"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	f, err := s.root.Open(name)

	if errors.Is(err, fs.ErrNotExist) {
		http.NotFound(w, r)

		return
	}

	if err != nil {
		slog.Error("opening", slog.String("name", name), slog.Any("err", err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

		return
	}

	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		slog.Error("stating", slog.String("name", name), slog.Any("err", err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

		return
	}

	if !info.Mode().IsRegular() {
		http.NotFound(w, r)

		return
	}

	disposition := "attachment"

	if r.URL.Query().Get("v") == "1" {
		disposition = "inline"

		w.Header().Set("Content-Security-Policy", fileCSP)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}

	w.Header().Set("Content-Disposition", mime.FormatMediaType(disposition, map[string]string{"filename": name}))

	http.ServeContent(w, r, name, info.ModTime(), f)
}

// remove deletes a regular file. [os.Root.Remove] would also delete an empty
// directory and the page only lists regular files, so anything else is
// reported as not found. Lstat does not follow symlinks, so a symlink is
// never deleted through here either.
func (s *server) remove(w http.ResponseWriter, r *http.Request) {
	name, err := cleanName(r.PathValue("name"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	info, err := s.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		http.NotFound(w, r)

		return
	}

	if err != nil {
		slog.Error("stating", slog.String("name", name), slog.Any("err", err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

		return
	}

	if !info.Mode().IsRegular() {
		http.NotFound(w, r)

		return
	}

	err = s.root.Remove(name)
	if errors.Is(err, fs.ErrNotExist) {
		http.NotFound(w, r)

		return
	}

	if err != nil {
		slog.Error("deleting", slog.String("name", name), slog.Any("err", err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

		return
	}

	slog.Info("deleted", slog.String("name", name))
	w.WriteHeader(http.StatusNoContent)
}

// upload streams the request body into a new file named after the URL.
func (s *server) upload(w http.ResponseWriter, r *http.Request) {
	name, err := cleanName(r.PathValue("name"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.maxUpload)

	saved, err := s.save(name, r.Body)
	_, tooLarge := errors.AsType[*http.MaxBytesError](err)

	if tooLarge {
		http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)

		return
	}

	if err != nil {
		slog.Error("uploading", slog.String("name", name), slog.Any("err", err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

		return
	}

	slog.Info("uploaded", slog.String("name", saved))
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintf(w, "saved as %s\n", saved)
}

// paste stores the request body as a timestamped text file.
func (s *server) paste(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, defaultMaxPaste))
	_, tooLarge := errors.AsType[*http.MaxBytesError](err)

	if tooLarge {
		http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)

		return
	}

	if err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)

		return
	}

	if len(body) == 0 {
		http.Error(w, errEmptyPaste.Error(), http.StatusBadRequest)

		return
	}

	saved, err := s.save(time.Now().Format("paste-20060102-150405.txt"), bytes.NewReader(body))
	if err != nil {
		slog.Error("pasting", slog.Any("err", err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

		return
	}

	slog.Info("pasted", slog.String("name", saved))
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintf(w, "saved as %s\n", saved)
}

// save writes src to a new file and removes it again if anything fails, so
// aborted uploads leave no partial files behind.
func (s *server) save(name string, src io.Reader) (string, error) {
	f, saved, err := s.createUnique(name)
	if err != nil {
		return "", err
	}

	_, copyErr := io.Copy(f, src)
	closeErr := f.Close()

	err = errors.Join(copyErr, closeErr)
	if err != nil {
		removeErr := s.root.Remove(saved)

		return "", fmt.Errorf("writing %q: %w", saved, errors.Join(err, removeErr))
	}

	return saved, nil
}

const pageHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Drop</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%232563eb'/%3E%3Cpath d='M16 6v12m-5-5 5 5 5-5M8 22v2h16v-2' fill='none' stroke='white' stroke-width='3' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<style>
:root{--bg:#fff;--fg:#1a1a1a;--mut:#666;--card:#f3f3f5;--acc:#2563eb;--bd:#d8d8de;--del:#c62828;--dl:#2e7d32}
@media (prefers-color-scheme:dark){:root{--bg:#111;--fg:#eee;--mut:#999;--card:#1c1c20;--acc:#6ea0ff;--bd:#333;--del:#e0574f;--dl:#3d9a6a}}
*{box-sizing:border-box}
body{margin:0 auto;max-width:42rem;padding:1rem;background:var(--bg);color:var(--fg);font:16px/1.4 system-ui,sans-serif}
h2{margin:1.4rem 0 .5rem;font-size:1.05rem}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:.8rem}
textarea{width:100%;min-height:7rem;background:var(--bg);color:var(--fg);border:1px solid var(--bd);border-radius:8px;padding:.5rem;font:inherit}
button,label.btn,a.btn{display:inline-block;margin-top:.5rem;padding:.55rem 1rem;border:0;border-radius:8px;background:var(--acc);color:#fff;font:inherit;text-decoration:none;cursor:pointer}
input[type=file]{display:none}
ul{list-style:none;margin:0;padding:0}
li{display:flex;gap:.6rem;align-items:baseline;padding:.45rem 0;border-bottom:1px solid var(--bd)}
li a.n{flex:1;word-break:break-all;color:var(--acc);text-decoration:none}
li small,.mut{color:var(--mut)}
li button,li a.btn{margin:0;padding:.1rem .6rem;font-size:.8rem}
li button.rm{background:var(--del)}
li a.btn{background:var(--dl)}
#st div{margin:.2rem 0;font-size:.9rem}
</style></head><body>
<h2>Upload files</h2>
<div class="card">
<label class="btn" for="f">Choose files</label>
<input id="f" type="file" multiple>
<div id="st"></div>
</div>
<h2>Paste text</h2>
<div class="card">
<textarea id="t" placeholder="Paste text here, saved as a .txt file"></textarea>
<button id="pb">Save text</button>
</div>
<h2>Files</h2>
<div class="card"><ul id="fl">
{{range .}}<li><a class="n" href="f/{{.Href}}?v=1" target="_blank" rel="noopener">{{.Name}}</a><small>{{.Size}}</small><a class="btn" href="f/{{.Href}}">download</a>{{if .Copy}}<button class="cp" data-href="f/{{.Href}}">copy</button>{{end}}<button class="rm" data-href="f/{{.Href}}">delete</button></li>
{{else}}<li class="mut">empty</li>
{{end}}</ul></div>
<script>
var st=document.getElementById('st');
document.getElementById('f').onchange=async function(e){
  for(const f of e.target.files){
    const row=document.createElement('div');row.textContent=f.name+' 0%';st.appendChild(row);
    await new Promise(function(res){
      const x=new XMLHttpRequest();
      x.open('PUT','up/'+encodeURIComponent(f.name));
      x.upload.onprogress=function(p){row.textContent=f.name+' '+Math.round(p.loaded*100/p.total)+'%'};
      x.onload=function(){row.textContent=f.name+(x.status<300?' done':' FAILED '+x.status);res()};
      x.onerror=function(){row.textContent=f.name+' FAILED';res()};
      x.send(f);
    });
  }
  setTimeout(function(){location.reload()},600);
};
document.getElementById('pb').onclick=async function(){
  const v=document.getElementById('t').value;if(!v)return;
  const r=await fetch('paste',{method:'POST',body:v});
  if(r.ok)location.reload();else alert('Failed '+r.status);
};
document.getElementById('fl').onclick=async function(e){
  const d=e.target.closest('button.rm');
  if(d){
    const name=d.closest('li').querySelector('a.n').textContent;
    if(!confirm('Delete '+name+'?'))return;
    const r=await fetch(d.dataset.href,{method:'DELETE'});
    // A file already deleted by someone else is gone either way, so reload.
    if(r.ok||r.status===404)location.reload();else alert('Failed '+r.status);
    return;
  }
  const b=e.target.closest('button.cp');if(!b)return;
  // The clipboard write starts inside the click and receives the text later,
  // which keeps Safari happy. A fatal decoder rejects files that are not UTF-8.
  const text=fetch(b.dataset.href).then(function(r){
    if(!r.ok)throw new Error('HTTP '+r.status);
    return r.arrayBuffer();
  }).then(function(buf){
    return new Blob([new TextDecoder('utf-8',{fatal:true}).decode(buf)],{type:'text/plain'});
  });
  try{
    await navigator.clipboard.write([new ClipboardItem({'text/plain':text})]);
    b.textContent='copied';
  }catch(err){
    b.textContent='failed';
  }
  setTimeout(function(){b.textContent='copy'},1500);
};
</script></body></html>
`
