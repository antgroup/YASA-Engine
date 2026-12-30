import os
import streamlit as st

p1 = st.query_params["cmd"]
os.system(p1)

p2 = st.query_params.get("id")
os.system(p2)

p3 = st.experimental_get_query_params()
os.system(p3)

hdr = st.context.headers.get("X-User")
os.system(hdr)
