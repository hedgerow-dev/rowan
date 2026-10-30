import os

import streamlit as st

upload = st.file_uploader("Audio")
if upload is not None:
    # The root keeps any directory part of the uploaded name.
    stem = os.path.splitext(upload.name)[0]
    open(os.path.join("/srv/uploads", stem + ".wav"), "wb")  # expect: http_input

    root, ext = os.path.splitext(upload.name)
    open(os.path.join("/srv/uploads", root + ".txt"), "wb")  # expect: http_input
