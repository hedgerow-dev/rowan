import asyncio
import subprocess

from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model="gpt-4o")


async def cleanup(goal: str) -> None:
    reply = await llm.ainvoke(f"One shell command to {goal}")
    await asyncio.create_subprocess_shell(reply.content)  # expect: llm_output


def rotate(goal: str) -> None:
    answer = llm.invoke(goal).content
    subprocess.Popen(["sh", "-c", answer])  # expect: llm_output
