"""Bot routine delivery and message_user length limit."""

import asyncio
import ssl
from pathlib import Path

import httpx

from ztatement.statements import require


class Webhook:
    def __init__(self, hook):
        self.hook = hook

    @staticmethod
    def fits(text):
        return len(text.encode("utf-16-le")) // 2 <= 500

    async def notify(self, request):
        async with asyncio.timeout(5):
            await self._post(request)

    async def _post(self, request):
        hook = self.hook
        key = Path(hook["secret"])
        info = key.lstat()
        require(key.is_absolute() and key.is_file() and not info.st_mode & 0o077)
        trust = ssl.create_default_context(cafile=hook.get("ca"))
        async with httpx.AsyncClient(timeout=5, verify=trust, trust_env=False) as http:
            response = await http.post(
                hook["url"],
                json={"event": "zloop-card", "request": request},
                headers={
                    "Authorization": "Bearer " + key.read_text().strip(),
                    "Idempotency-Key": "zloop-card-" + request,
                },
            )
        require(response.status_code == 200)
        # Rakazo accepts but ignores a delivery that starts no routine.
        require(response.json().get("ignored") is not True)
