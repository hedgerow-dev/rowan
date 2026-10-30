"""Functions in a Gradio app that no component calls."""

import os

import gradio as gr


def cleanup(path):
    # Never wired to a component: called only with the app's own value.
    os.system("rm -rf " + path)


def status():
    return "ok"


cleanup("/tmp/cache")
demo = gr.Interface(fn=status, inputs=None, outputs="text")
