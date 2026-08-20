import json
import urllib.error
import urllib.request
from typing import Optional


class LocalModelRunner:
    """Local model runner abstraction for offline inference.

    Targets Qwen2.5-Coder-7B-Instruct running locally on 127.0.0.1.
    Strictly verifies offline execution with no outbound connections beyond loopback.
    """

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:8080/v1/chat/completions",
        model_name: str = "Qwen2.5-Coder-7B-Instruct",
        mock_response_generator: Optional[callable] = None,
    ):
        self.endpoint = endpoint
        self.model_name = model_name
        self.mock_response_generator = mock_response_generator

        # Enforce offline constraint: endpoint MUST be localhost / 127.0.0.1
        if not (self.endpoint.startswith("http://127.0.0.1") or self.endpoint.startswith("http://localhost")):
            raise ValueError(
                f"Security violation: Model runner endpoint must be bound strictly to localhost (127.0.0.1). Got: {self.endpoint}"
            )

    def generate(self, prompt: str, system_prompt: str = "") -> str:
        """Dispatches prompt to local offline model and returns raw string response content."""
        content, _ = self.generate_with_meta(prompt, system_prompt)
        return content

    def generate_with_meta(self, prompt: str, system_prompt: str = "") -> tuple[str, str]:
        """Dispatches prompt and returns (content, self_reported_model_id) directly from the HTTP response payload."""
        if self.mock_response_generator is not None:
            res = self.mock_response_generator(prompt)
            if isinstance(res, tuple):
                return res
            return res, "mock-fixture-not-real-model"

        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model_name,
            "messages": messages,
            "temperature": 0.1,  # Low temperature for deterministic code analysis
            "max_tokens": 1024,
        }

        data_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=data_bytes,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                resp_bytes = resp.read()
                resp_json = json.loads(resp_bytes.decode("utf-8"))
                model_id = resp_json.get("model", "unknown-model")
                choices = resp_json.get("choices", [])
                if not choices:
                    raise RuntimeError("Local model returned empty choices array")
                content = choices[0].get("message", {}).get("content", "")
                return content, model_id
        except urllib.error.URLError as e:
            raise RuntimeError(f"Failed to connect to local offline model at {self.endpoint}: {e}")
