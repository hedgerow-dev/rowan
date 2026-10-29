import os

from google import genai

client = genai.Client()


def suggest(task: str) -> None:
    response = client.models.generate_content(model="gemini-2.5-flash", contents=task)
    os.system(response.text)  # expect: llm_output


class GeminiChat:
    def __init__(self, key: str) -> None:
        self.client = genai.Client(api_key=key)

    async def suggest(self, task: str) -> None:
        response = await self.client.aio.models.generate_content(model="gemini-2.5-flash", contents=task)
        os.system(response.text)  # expect: llm_output
