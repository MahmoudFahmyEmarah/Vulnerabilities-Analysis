"""Sign-in page: the only page shown until a user has signed in.

Left: what the dashboard is, with the animated picture (ui/brand.py). Right: the company logo over the
sign-in form. Nothing from the reports is loaded or shown here.
"""
from __future__ import annotations

import streamlit as st

import settings
from tools import auth
from ui import account, brand


def render() -> None:
    config = settings.load_config()["app"]
    _, body, _ = st.columns([0.35, 4, 0.35])
    panel, form = body.columns([1.2, 1], gap="large", vertical_alignment="center")
    with panel:
        st.html(brand.login_panel(config.get("title", "Security Posture Dashboard"), config.get("team", "")))
    with form:
        st.html(brand.login_header())
        notice = st.session_state.pop("auth_notice", "")
        if notice:
            st.info(notice)
        if not auth.load_users():
            st.warning("No accounts exist yet. Create the first admin in a terminal in the project folder, then "
                       "reload this page:", icon=":material/person_add:")
            st.code("python -m tools.auth add <name> --role admin", language="bash")
            return
        with st.container(border=True):
            with st.form("sign_in", border=False):
                name = st.text_input("User name", autocomplete="username")
                password = st.text_input("Password", type="password", autocomplete="current-password")
                submitted = st.form_submit_button("Sign in", type="primary", icon=":material/login:", width="stretch")
            if submitted:
                try:
                    account.sign_in(auth.sign_in(name, password))
                    st.rerun()
                except auth.AuthError as error:
                    st.error(str(error))
        st.caption("Forgot your password? Ask an admin to set a new one. Reloading the page signs you out.")
