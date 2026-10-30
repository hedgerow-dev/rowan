import os
import subprocess

import gradio as gr


def ping(host):
    return subprocess.getoutput("ping -c 1 " + host)  # expect: http_input


def lookup(name, count):
    os.system(f"grep {name} /var/log/app.log")  # expect: http_input


def reply(message, history):
    return os.popen("echo " + message).read()  # expect: http_input


demo = gr.Interface(fn=ping, inputs="text", outputs="text")
gr.Interface(lookup, ["text", "number"], "text")
gr.ChatInterface(reply)

with gr.Blocks() as blocks:
    box = gr.Textbox()
    out = gr.Textbox()

    def convert(path):
        subprocess.run(f"convert {path} out.png", shell=True)  # expect: http_input

    def archive(target):
        os.system("tar czf out.tgz " + target)  # expect: http_input

    gr.Button().click(fn=convert, inputs=box, outputs=out)
    box.submit(archive, box, out)
