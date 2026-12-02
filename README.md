# go-drop

Dead simple data sharing server.

## Purpose

Share files and simple data over HTTP between a server and a client using a clean, lean HTTP interface and zero-dependency Go code

## Usage

- Use a web client (e.g. web browser), open `https://<host>:8000/`, leave the user name empty and enter the token as password

- Download a file via `curl`

  ```bash
  curl -k -u ":${TOKEN}" -OJ https://<host>:8000/f/<filename>
  ```

- Upload a file via `curl`

  ```bash
  curl -k -u ":${TOKEN}" -T <filepath> https://<host>:8000/up/<filename>
  ```

- Delete a file via `curl`

  ```bash
  curl -k -u ":${TOKEN}" -X DELETE https://<host>:8000/f/<filename>
  ```

- Save text via `curl`

  ```bash
  echo hello | curl -k -u ":${TOKEN}" --data-binary @- https://<host>:8000/paste
  ```

`-k` is only needed with the self-signed certificate

## Configuration

`./script/run.sh` reads the following environment variables, all optional:

| Variable                                  | Default                                           | Effect                                            |
| ----------------------------------------- | ------------------------------------------------- | ------------------------------------------------- |
| `KEMA_CONTAINER_EXECUTABLE_NAME`          | `podman`                                          | Container engine                                  |
| `KEMA_DROP_BASE_PATH`                     | `~/Downloads`                                     | Directory to share                                |
| `KEMA_DROP_STATE_PATH`                    | `${XDG_STATE_HOME:-~/.local/state}/go-drop`       | Where the token and the self-signed pair are kept |
| `KEMA_DROP_TOKEN`                         | generated once in the state directory             | Token to use instead                              |
| `KEMA_DROP_TLS_CERT`, `KEMA_DROP_TLS_KEY` | self-signed pair in the state directory           | Own certificate and key, must be set together     |
| `KEMA_DROP_TLS_SAN`                       | `localhost`, `127.0.0.1`, `::1`                   | Alternative names of the self-signed certificate  |

The server itself is configured with `DIR`, `ADDR`, `TLS_CERT`, `TLS_KEY`, `TOKEN` and `MAX_UPLOAD`, see the documentation

## Deployment

### Local

- Run server. On first run, a token and a self-signed certificate are generated in `${HOME}/.local/state/go-drop`

  ```bash
  ./script/run.sh
  ```

- Read the token

  ```bash
  cat "${HOME}/.local/state/go-drop/token"
  ```

### Production

- Run `ghcr.io/kema-dev/go-drop` with appropriate environment variables, mount a volume for persistence as needed

## Documentation

```bash
go doc -http ./cmd/drop
```
