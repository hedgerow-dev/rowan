"""Lookalike sources that are not attacker input."""

import os
import subprocess

from mycli import tool
from twilio.rest import Client

sms = Client()


@tool
def deploy(env: str) -> None:
    # A CLI framework's own @tool decorator: not a LangChain tool.
    os.system("deploy " + env)


def notify(to: str) -> None:
    # Twilio's messages.create sends an SMS; its result is not LLM output.
    msg = sms.messages.create(to=to, from_="+15550100", body="done")
    subprocess.run("logger sent " + msg.sid, shell=True)
