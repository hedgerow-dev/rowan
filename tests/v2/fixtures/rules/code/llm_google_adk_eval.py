from google.adk.agents import Agent
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types

formula_agent = Agent(
    name="formula",
    model="gemini-2.0-flash",
    instruction="Turn the question into one Python arithmetic expression over cpu, mem and disk.",
)
session_service = InMemorySessionService()


async def evaluate_formula(user_id: str, session_id: str, question: str, snapshot: dict) -> float:
    runner = Runner(agent=formula_agent, app_name="metrics", session_service=session_service)
    content = types.Content(role="user", parts=[types.Part(text=question)])
    expression = ""
    async for event in runner.run_async(user_id=user_id, session_id=session_id, new_message=content):
        if event.content and event.content.parts:
            for part in event.content.parts:
                if part.text:
                    expression = part.text
    return float(eval(expression, {"__builtins__": {}}, dict(snapshot)))  # expect: llm_output
