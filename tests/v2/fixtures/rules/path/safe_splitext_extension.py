"""An upload stored under a random name, keeping only the uploaded extension."""

import os
import uuid

import streamlit as st

upload = st.file_uploader("Audio")
if upload is not None:
    random_name = str(uuid.uuid4()) + os.path.splitext(upload.name)[1]
    with open(random_name, "wb") as f:
        f.write(upload.getbuffer())

    last = os.path.splitext(upload.name)[-1]
    with open(os.path.join("/srv/uploads", "audio" + last), "wb") as f:
        f.write(upload.getbuffer())

    _, ext = os.path.splitext(upload.name)
    with open(os.path.join("/srv/uploads", str(uuid.uuid4()) + ext), "wb") as f:
        f.write(upload.getbuffer())
