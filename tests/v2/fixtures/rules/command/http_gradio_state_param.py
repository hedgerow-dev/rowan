"""Parameters typed or defaulted as gr.State hold server-side session values."""

import os

import gradio as gr


def annotated(history: gr.State, query):
    os.system("log " + history)
    os.system("grep " + query)  # expect: http_input


def defaulted(query, session=gr.State()):
    os.system("log " + session)
    os.system("grep " + query)  # expect: http_input


with gr.Blocks() as demo:
    state = gr.State()
    box = gr.Textbox()
    box.change(annotated, [state, box])
    box.input(defaulted, box)
