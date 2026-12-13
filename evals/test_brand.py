"""The company logo (a file, or the company name as text) and the sign-in page's animated picture."""
from __future__ import annotations

import base64
import xml.dom.minidom

from ui import brand

SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10"/></svg>'


def _write(path, content=SVG):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_no_logo_file_means_no_logo(tmp_path):
    assert brand.logo_file(tmp_path, configured="") is None
    assert brand.logo_file(tmp_path, configured="assets/missing.svg") is None


def test_logo_from_the_assets_folder(tmp_path):
    png = _write(tmp_path / "assets" / "stc_logo.png", "not really a png")
    assert brand.logo_file(tmp_path, configured="") == png
    svg = _write(tmp_path / "assets" / "stc_logo.svg")
    assert brand.logo_file(tmp_path, configured="") == svg          # the .svg comes first


def test_configured_logo_wins_and_falls_back(tmp_path):
    _write(tmp_path / "assets" / "stc_logo.svg")
    own = _write(tmp_path / "brand" / "company.svg")
    assert brand.logo_file(tmp_path, configured="brand/company.svg") == own
    assert brand.logo_file(tmp_path, configured="brand/gone.svg") == tmp_path / "assets" / "stc_logo.svg"


def test_logo_must_be_an_image_of_a_sane_size(tmp_path):
    _write(tmp_path / "brand" / "logo.html", "<script>alert(1)</script>")
    assert brand.logo_file(tmp_path, configured="brand/logo.html") is None
    _write(tmp_path / "assets" / "stc_logo.svg", "")
    assert brand.logo_file(tmp_path, configured="") is None          # an empty file is not a logo
    _write(tmp_path / "assets" / "stc_logo.svg", "x" * (brand.MAX_LOGO_BYTES + 1))
    assert brand.logo_file(tmp_path, configured="") is None


def test_logo_markup_is_an_image_with_the_file_inside(tmp_path):
    path = _write(tmp_path / "assets" / "stc_logo.svg")
    markup = brand.logo_html(40, path)
    assert markup.startswith('<img class="sp-logo" src="data:image/svg+xml;base64,')
    assert base64.b64encode(SVG.encode()).decode() in markup
    assert "height:40px" in markup


def test_without_a_file_the_company_name_is_text(monkeypatch):
    monkeypatch.setattr(brand, "logo_file", lambda root=None, configured=None: None)
    monkeypatch.setattr(brand, "company", lambda: 'stc <b>"x"</b>')
    markup = brand.logo_html(40)
    assert markup.startswith('<span class="sp-wordmark"')
    assert "<b>" not in markup and "&lt;b&gt;" in markup


def test_scene_is_one_well_formed_picture_without_script():
    scene = brand.scene()
    document = xml.dom.minidom.parseString(scene)
    assert document.documentElement.tagName == "svg"
    assert not document.getElementsByTagName("script")
    assert "http://" not in scene.replace("http://www.w3.org/2000/svg", "") and "https://" not in scene
    assert "prefers-reduced-motion" in scene                         # stands still on request
    assert len(document.getElementsByTagName("g")) == len(brand._SERVERS) + 1   # the servers and the beam


def test_login_panel_escapes_names_from_the_config():
    panel = brand.login_panel('Dash <script>alert(1)</script>', 'Team "A" & <i>B</i>')
    assert "<script>" not in panel and "<i>" not in panel
    assert "Dash &lt;script&gt;" in panel and "&amp; &lt;i&gt;B&lt;/i&gt;" in panel
    assert 'src="data:image/svg+xml;base64,' in panel
    assert all(step in panel for step in brand.STEPS)


def test_login_panel_without_a_team():
    panel = brand.login_panel("Security Posture Dashboard", "")
    assert '<div class="eyebrow">Security posture</div>' in panel
