# Settings

## The target file

A [TOML](https://toml.io) file with up to three sections. Leave a section out to skip its checks. [demo/demo_target.toml](../demo/demo_target.toml) is a complete example.

The file has a test password and a test key in it. Do not use real ones, and do not commit your file if the test server can be reached by others.

### `[oauth]`

| Setting | Meaning |
|---|---|
| `authorize_url` | Start of the login. Must redirect back with a code, without a login page |
| `callback_url` | The address of your app that receives the code |
| `token_url` | Exchanges codes and refresh tokens |
| `client_id` | ID of a test client |
| `client_secret` | Its secret. Optional |
| `redirect_uri` | The registered address, usually the same as `callback_url` |
| `unregistered_redirect_uri` | An address that is not registered, for example `https://attacker.example/callback` |
| `id_token_validation_endpoint` | An address that accepts `Authorization: Bearer <ID token>`. Optional. Without it that check is ERROR |

### `[api_key]`

| Setting | Meaning |
|---|---|
| `read_endpoint` | Can be read with the key (GET) |
| `write_endpoint` | Must refuse the key (POST) |
| `valid_readonly_key` | A test key that may only read |
| `header_name` | Header for the key, for example `X-API-Key`. Without it, `Authorization: Bearer` is used |
| `rate_limit_test_endpoint` | Where the burst of requests goes (GET) |
| `rate_limit_request_count` | Size of the burst. Default 50 |
| `error_triggering_request` | `{ endpoint = "...", malformed_key = "..." }`, a request with a wrong key |

### `[session]`

| Setting | Meaning |
|---|---|
| `login_url` | Receives the login (POST) and answers with a session cookie |
| `protected_endpoint` | Only works when logged in (GET) |
| `csrf_target_endpoint` | Changes something for the logged-in user (POST) |
| `logout_url` | Ends the session (POST) |
| `test_credentials` | `{ username = "...", password = "..." }` of a test account |
| `login_as_form` | `true` sends the login as an HTML form. Default `false`, which sends JSON |
| `csrf_body` | A change that your server accepts. Default `{"email": "iff-sentinel-test@example.com"}` |
| `csrf_content_type` | Default `text/plain`, which other websites can send without asking |

## The snippet file

Optional. It says which code belongs to which check, so the AI model can point at the right place and the viewer can show it. [demo/snippet_map.json](../demo/snippet_map.json) is an example.

```json
{
  "session_logout_invalidation": { "file": "src/session.py", "find": "def logout(", "lines": 12 }
}
```

Sentinel takes the lines from the first line that contains `find`. It reads them from the real file, so they always match the code. `lines` is at most 40, and the default is 15.

```bash
python cli/sentinel.py run --target-config my_target.toml --snippets my_snippets.json --source ../my-app
```

`compare` reads the code from the commit it is testing, so it does not need `--source`.

## The results

| File | Made by | Content |
|---|---|---|
| `probe_results.json` | probe engine | Every check with its request, result and evidence |
| `report.json` | analysis | Summary, result of every check, and an explanation for each one that did not pass |

`python cli/sentinel.py run --help` shows all options.
