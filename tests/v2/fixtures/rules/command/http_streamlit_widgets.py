import os
import subprocess

import streamlit as st

host = st.text_input("Host")
os.system("ping -c 1 " + host)  # expect: http_input

script = st.sidebar.text_area("Script")
subprocess.run(script, shell=True)  # expect: http_input

if prompt := st.chat_input("Ask"):
    os.popen("echo " + prompt)  # expect: http_input

upload = st.file_uploader("Archive")
if upload is not None:
    os.system("tar xzf " + upload.name)  # expect: http_input
