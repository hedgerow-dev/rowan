"""Chainlit messages the app builds itself, and another library's on_message."""

import os

import chainlit as cl
from bus import events


@cl.on_chat_start
async def start():
    msg = cl.Message(content="uptime")
    os.system(msg.content)
    await msg.send()


@events.on_message
def handle(message):
    os.system("log " + message)
