"""A `completion` function that is not litellm's."""

import os

from shell_helpers import completion
from tabcomplete import engine


def complete(prefix: str) -> None:
    # Shell tab-completion helpers: their result is a local word list.
    words = completion(model="bash", messages=[prefix])
    os.system("echo " + words)
    more = engine.acompletion(prefix)
    os.system("echo " + more)
