"""Users (admins only): accounts, roles, passwords, and which applications each user may see."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from tools import auth, groups
from ui import account, state, theme

_NEW_GROUP = "New group…"


def _when(text: str) -> str:
    return text.replace("T", " ")[:16] if text else "never"


def _access_text(user: dict) -> str:
    if user.get("role") == auth.ADMIN:
        return "Everything (admin)"
    return ", ".join(user.get("groups") or []) or "All applications"


def _accounts(users: dict[str, dict]) -> None:
    with st.container(border=True):
        theme.title("Accounts")
        st.dataframe(pd.DataFrame([{"User": name, "Role": auth.ROLES.get(u.get("role"), u.get("role")),
                                    "Sees": _access_text(u), "Created": _when(u.get("created", "")),
                                    "Created by": u.get("created_by", ""), "Last sign-in": _when(u.get("last_login", ""))}
                                   for name, u in sorted(users.items())]), hide_index=True)


def _add_account(me: str, known: dict[str, list[str]], applications: list[str]) -> None:
    theme.title("Add an account", f"Passwords need at least {auth.config()['min_password_length']} characters. "
                                  "Give the password to the person directly; they can change it from the sidebar.")
    with st.form("add_user", clear_on_submit=True, border=False):
        name = st.text_input("User name", help="Letters, digits, dot, dash, underscore or @.")
        role = st.segmented_control("Role", list(auth.ROLES), format_func=auth.ROLES.get, default=auth.OWNER)
        st.markdown("**What this user sees**")
        st.caption("Leave both boxes empty for every application. Admins always see everything.")
        picked_groups = st.multiselect("Existing application groups", sorted(known, key=str.casefold),
                                       placeholder="None", help="The user sees the applications of these groups only.")
        picked_apps = st.multiselect("Or pick applications to make a new group", applications, placeholder="None",
                                     help="One application or several. They are saved as a named group you can "
                                          "reuse for other users and in the sidebar filter.")
        group_name = st.text_input("Name for the new group", placeholder="e.g. Kafka team",
                                   help="Needed when you pick several applications. With a single application you "
                                        "can leave it empty: the group takes the application's name.")
        password = st.text_input("Password", type="password", autocomplete="new-password")
        again = st.text_input("Repeat the password", type="password", autocomplete="new-password")
        if st.form_submit_button("Add account", type="primary", icon=":material/person_add:"):
            try:
                if password != again:
                    raise auth.AuthError("The two passwords differ.")
                chosen_role = role or auth.OWNER
                auth.check_new_user(name, chosen_role, password)   # before a group is created for nobody
                assigned = list(picked_groups)
                if picked_apps:
                    wanted = group_name.strip() or (picked_apps[0] if len(picked_apps) == 1 else "")
                    if not wanted:
                        raise auth.AuthError("Give the new group of applications a name.")
                    created = groups.save_group(wanted, picked_apps, by=me, replace=False)
                    if created not in assigned:
                        assigned.append(created)
                elif group_name.strip():
                    raise auth.AuthError("Pick the applications for the new group, or clear its name.")
                auth.add_user(name, chosen_role, password, by=me, groups=assigned)
                st.session_state["u_notice"] = (
                    f"Added {auth.normalise(name)}. " + (
                        "As an admin they see everything." if chosen_role == auth.ADMIN else
                        f"They see: {', '.join(assigned)}." if assigned else "They see every application."))
                st.rerun()
            except auth.AuthError as error:
                st.error(str(error))


def _change_account(me: str, users: dict[str, dict], known: dict[str, list[str]]) -> None:
    theme.title("Change an account")
    picked = st.selectbox("Account", sorted(users), key="u_pick")
    if not picked:
        return
    current = users[picked].get("role", auth.OWNER)
    role_column, button_column = st.columns([2, 1], vertical_alignment="bottom")
    new_role = role_column.segmented_control("Role", list(auth.ROLES), format_func=auth.ROLES.get,
                                             default=current, key=f"u_role_{picked}")
    if button_column.button("Save role", key="u_save_role", disabled=not new_role or new_role == current,
                            width="stretch"):
        try:
            auth.set_role(picked, new_role, by=me)
            st.rerun()
        except auth.AuthError as error:
            st.error(str(error))

    held = [name for name in users[picked].get("groups") or []]
    options = sorted(set(known) | set(held), key=str.casefold)
    access_column, save_column = st.columns([2, 1], vertical_alignment="bottom")
    wanted = access_column.multiselect(
        "Application groups this user sees", options, default=held, key=f"u_groups_{picked}",
        placeholder="All applications", disabled=current == auth.ADMIN,
        help="Empty = every application. Make or change groups under 'Application groups' below.")
    if save_column.button("Save access", key="u_save_groups", width="stretch",
                          disabled=current == auth.ADMIN or sorted(wanted) == sorted(held)):
        auth.set_groups(picked, wanted, by=me)
        st.session_state["u_notice"] = (f"{picked} now sees: {', '.join(wanted)}." if wanted
                                        else f"{picked} now sees every application.")
        st.rerun()
    if current == auth.ADMIN:
        st.caption("Admins always see every application.")
    missing = [name for name in held if name not in known]
    if missing:
        st.warning(f"The group(s) {', '.join(missing)} no longer exist, so they give this user nothing.")

    with st.form("reset_password", clear_on_submit=True, border=False):
        password = st.text_input(f"New password for {picked}", type="password", autocomplete="new-password")
        again = st.text_input("Repeat it", type="password", autocomplete="new-password")
        if st.form_submit_button("Set password", icon=":material/key:"):
            try:
                if password != again:
                    raise auth.AuthError("The two passwords differ.")
                auth.set_password(picked, password, by=me)
                st.success(f"New password set for {picked}.")
            except auth.AuthError as error:
                st.error(str(error))
    confirm = st.checkbox(f"Yes, remove {picked}", key=f"u_confirm_{picked}", disabled=picked == me)
    if st.button("Remove account", key="u_remove", icon=":material/person_remove:",
                 disabled=not confirm or picked == me):
        try:
            auth.remove_user(picked, by=me)
            st.rerun()
        except auth.AuthError as error:
            st.error(str(error))
    if picked == me:
        st.caption("You cannot remove your own account or take the admin role from yourself.")


def _groups(me: str, users: dict[str, dict], known: dict[str, list[str]], servers: pd.Series) -> None:
    """Named groups of applications: list, create, change, remove."""
    applications = list(servers.index)
    with st.container(border=True):
        theme.title("Application groups",
                    "A group is a name for one or more applications. Give groups to users to limit what they see; "
                    "every group also appears in the sidebar's Applications filter.")
        if known:
            rows = []
            for name, apps in sorted(known.items(), key=lambda item: item[0].casefold()):
                holders = [user for user, entry in users.items() if name in (entry.get("groups") or [])]
                absent = [app for app in apps if app not in servers.index]
                rows.append({"Group": name, "Applications": len(apps),
                             "Servers": int(servers.reindex(apps).fillna(0).sum()),
                             "Given to": ", ".join(sorted(holders)) or "nobody",
                             "Application names": ", ".join(apps),
                             "Not in the loaded reports": ", ".join(absent)})
            st.dataframe(pd.DataFrame(rows), hide_index=True,
                         column_config={"Application names": st.column_config.TextColumn(width="large")})
        else:
            st.caption("No groups yet. Make one here, or while adding an account.")

        choice = st.selectbox("Group to change", [_NEW_GROUP] + sorted(known, key=str.casefold), key="g_pick")
        existing = None if choice == _NEW_GROUP else choice
        current = known.get(existing, []) if existing else []
        name_column, apps_column = st.columns([1, 2])
        name = existing or name_column.text_input("Group name", key="g_name", placeholder="e.g. Kafka team")
        if existing:
            name_column.text_input("Group name", value=existing, disabled=True, key=f"g_name_{existing}")
        wanted = apps_column.multiselect("Applications in the group", sorted(set(applications) | set(current), key=str.casefold),
                                         default=current, key=f"g_apps_{existing or 'new'}")
        holders = groups.users_of(existing) if existing else []
        if holders:
            st.caption(f"Saving changes what these users see: {', '.join(holders)}.")
        save, remove, confirm_column = st.columns([1, 1, 3], vertical_alignment="center")
        if save.button("Save group", type="primary", key="g_save", width="stretch",
                       disabled=not wanted or (bool(existing) and sorted(wanted) == sorted(current))):
            try:
                saved = groups.save_group(name, wanted, by=me, replace=bool(existing))
                st.session_state["u_notice"] = f"Saved the group '{saved}' with {len(wanted)} application(s)."
                st.rerun()
            except auth.AuthError as error:
                st.error(str(error))
        if existing:
            confirm = confirm_column.checkbox(f"Yes, remove the group '{existing}'", key=f"g_confirm_{existing}")
            if remove.button("Remove group", key="g_remove", width="stretch", disabled=not confirm):
                try:
                    groups.remove_group(existing, by=me)
                    st.session_state["u_notice"] = f"Removed the group '{existing}'."
                    st.rerun()
                except auth.AuthError as error:
                    st.error(str(error))


def render() -> None:
    if not account.is_admin():
        st.error("Only admins can manage users.")
        return
    me = account.name()
    users = auth.load_users()
    known = groups.load_groups()
    data = state.load()   # admins are never limited, so this is every application in the reports
    servers = (data.devices.groupby("Applications")["Device Name"].nunique().sort_index(key=lambda s: s.str.casefold())
               if not data.devices.empty else pd.Series(dtype=int))
    theme.hero("Users · access", "Who can use the dashboard, and what they see",
               "Admins see every page and every application. Platform owners see every page except Settings and "
               "this one; give them application groups to limit them to their own applications on every page. "
               "Passwords are stored only as salted hashes in " f"{auth.config()['users_file']}.",
               [("Accounts:", str(len(users))), ("Admins:", str(sum(u.get("role") == auth.ADMIN for u in users.values()))),
                ("Application groups:", str(len(known)))])
    notice = st.session_state.pop("u_notice", "")
    if notice:
        st.success(notice)

    _accounts(users)
    left, right = st.columns(2)
    with left, st.container(border=True):
        _add_account(me, known, list(servers.index))
    with right, st.container(border=True):
        _change_account(me, users, known)
    _groups(me, users, known, servers)
