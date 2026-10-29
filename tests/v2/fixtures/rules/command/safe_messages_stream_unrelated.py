"""`.messages.stream` on a chat-service client, not Anthropic's."""

import subprocess

from chatops import ChannelClient

channel = ChannelClient()


def tail(room: str) -> None:
    # A chat service streams a room's messages; they are not model output.
    with channel.messages.stream(room=room, max_tokens=10) as stream:
        for msg in stream.text_stream:
            subprocess.run("logger " + msg, shell=True)
