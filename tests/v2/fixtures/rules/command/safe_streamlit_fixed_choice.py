"""Streamlit widgets that only return one of the app's own values."""

import os

import streamlit as st

env = st.selectbox("Environment", ["staging", "prod"])
os.system("deploy " + env)

verbose = st.checkbox("Verbose")
os.system(f"deploy --verbose={verbose}")

workers = st.slider("Workers", 1, 8)
os.system(f"scale {workers}")
