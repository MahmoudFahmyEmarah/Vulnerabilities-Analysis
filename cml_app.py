"""Launcher for hosting the dashboard as a Cloudera Machine Learning (CML) Application.

In CML: Applications -> New Application -> Script: cml_app.py
CML gives the application a port in CDSW_APP_PORT and proxies it; the app must listen
on 127.0.0.1 at that port. Outside CML this starts the app on port 8100.

Which Python runs the dashboard, first one that works:
  1. DASHBOARD_PYTHON, if that variable names an interpreter;
  2. the project's own environment, .venv, if it exists (python -m venv .venv);
  3. the Python that runs this script (the CML runtime's).
Installing the libraries into .venv keeps them apart from the packages the CML runtime ships
(mlflow, botocore, langchain ...), so pip reports no conflicts and nothing of the runtime changes.
"""
import os
import subprocess
import sys

try:
    project_dir = os.path.dirname(os.path.abspath(__file__))
except NameError:  # CML can run the script without __file__; it starts in the project folder
    project_dir = os.getcwd()


def _has_streamlit(python):
    try:
        return subprocess.run([python, "-c", "import streamlit"], capture_output=True, timeout=120).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def dashboard_python():
    """The interpreter to start the dashboard with (see the list at the top of this file)."""
    wanted = os.environ.get("DASHBOARD_PYTHON", "").strip()
    candidates = [wanted] if wanted else []
    candidates += [os.path.join(project_dir, ".venv", "bin", "python"),
                   os.path.join(project_dir, ".venv", "Scripts", "python.exe")]
    for python in candidates:
        if not os.path.isfile(python):
            if python == wanted:
                print(f"DASHBOARD_PYTHON points to {python}, which does not exist. Trying the next choice.", flush=True)
            continue
        if _has_streamlit(python):
            return python
        print(f"{python} has no Streamlit installed (run its pip install -r requirements.txt). "
              "Trying the next choice.", flush=True)
    return sys.executable


if __name__ == "__main__" or "CDSW_APP_PORT" in os.environ:
    python = dashboard_python()
    port = os.environ.get("CDSW_APP_PORT", "8100")
    print(f"Starting the dashboard with {python} on port {port}.", flush=True)
    subprocess.run(
        [python, "-m", "streamlit", "run", "app.py",
         "--server.port", port,
         "--server.address", "127.0.0.1",
         "--server.headless", "true",
         "--browser.gatherUsageStats", "false"],
        cwd=project_dir,
        check=True,
    )
