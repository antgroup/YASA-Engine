import streamlit as st
import streamlit.components.v1 as components

url = st.text_input("Target URL")
components.iframe(url)
st.link_button("Open", url)
