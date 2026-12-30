import streamlit as st

bio = st.text_input("Bio")
st.markdown(bio)
st.markdown(bio, unsafe_allow_html=False)
st.write(bio)
