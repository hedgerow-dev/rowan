import os

import chainlit as cl


@cl.on_message
async def main(message: cl.Message):
    os.system("say " + message.content)  # expect: http_input
