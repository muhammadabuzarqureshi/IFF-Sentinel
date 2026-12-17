"""Asks an AI model on this computer to explain a finding."""

import json
import urllib.error
import urllib.request
from pathlib import Path, PureWindowsPath
from urllib.parse import urlsplit

DEFAULT_ENDPOINT = "http://127.0.0.1:11434/v1/chat/completions"
DEFAULT_MODEL = "qwen2.5-coder:7b"
PROMPT = Path(__file__).with_name("prompt.txt").read_text(encoding="utf-8")
MAX_ANSWER = 1_000_000
SCHEMA = {
    "type": "object",
    "properties": {"explanation": {"type": "string"}, "recommendation": {"type": "string"}},
    "required": ["explanation", "recommendation"],
    "additionalProperties": False,
}


class ModelError(Exception):
    """The model gave no useful answer."""


class ModelOffline(ModelError):
    """Nothing is listening, so asking again makes no sense."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


# No proxy and no redirect: the report never leaves this computer.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)


def check_local(endpoint):
    try:
        parts = urlsplit(endpoint)
        host, _ = parts.hostname, parts.port
    except ValueError:
        parts, host = None, None
    if not parts or parts.scheme != "http" or parts.username or host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"The model must run on this computer, for example {DEFAULT_ENDPOINT}. Got: {endpoint}")


def explain(probe, snippet, fix, endpoint, model, timeout=300):
    """Asks for an explanation that fits the code. `fix` is the built-in fix, which the model must follow."""
    check_local(endpoint)
    facts = {k: probe.get(k) for k in ("id", "description", "expected_behavior", "actual_behavior", "evidence")}
    code = f"{snippet['file']}, line {snippet['line_range'][0]}:\n{snippet['snippet']}" if snippet else "Not given."
    prompt = PROMPT.replace("{{check}}", json.dumps(facts, indent=2)).replace("{{code}}", code).replace("{{fix}}", fix)
    messages = [{"role": "user", "content": prompt}]

    problem = ""
    for _ in range(2):
        answer, name = ask(messages, endpoint, model, timeout)
        try:
            explanation, recommendation = read_answer(answer)
            return {"model": name, "explanation": explanation, "recommendation": recommendation}
        except ModelError as e:
            problem = str(e)
            messages += [
                {"role": "assistant", "content": answer},
                {"role": "user", "content": f"That was not usable: {problem}. Answer again with only the JSON object."},
            ]
    raise ModelError(problem)


def ask(messages, endpoint, model, timeout):
    body = {
        "model": model,
        "messages": messages,
        "temperature": 0.1,
        "max_tokens": 600,
        "response_format": {"type": "json_schema", "json_schema": {"name": "finding", "strict": True, "schema": SCHEMA}},
    }
    request = urllib.request.Request(endpoint, json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        with OPENER.open(request, timeout=timeout) as response:
            data = json.loads(response.read(MAX_ANSWER))
        answer = data["choices"][0]["message"]["content"]
        if not isinstance(answer, str):
            raise ModelError("the answer has no text")
    except urllib.error.HTTPError as e:
        detail = e.read(300).decode("utf-8", "replace")
        raise ModelError(f"HTTP {e.code} {detail}") from None
    except (TimeoutError, ValueError, KeyError, IndexError, TypeError) as e:
        raise ModelError(f"no usable answer ({type(e).__name__})") from None
    except OSError as e:
        raise ModelOffline(str(e)) from None
    # llama-server can report the full path of the model file. Keep only its name.
    name = PureWindowsPath(str(data.get("model") or "unknown model")).name
    return answer, name[:100]


def read_answer(text):
    start, end = text.find("{"), text.rfind("}")
    try:
        data = json.loads(text[start : end + 1]) if start >= 0 else None
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise ModelError("it is not a JSON object")
    values = [data.get("explanation"), data.get("recommendation")]
    if not all(isinstance(v, str) and v.strip() for v in values):
        raise ModelError("explanation and recommendation must both be text")
    return tuple(v.strip() for v in values)
