"""A `.click(fn)` listener in a file that does not use Gradio."""

import os

from toolkit import Button


def on_press(target):
    os.system("open " + target)


Button("Open").click(on_press)
