import xml.etree.ElementTree as ElementTree

import pytest

from scripts.set_windows_code_page import NAMESPACE, with_code_page

MANIFEST = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
"""


def test_the_code_page_is_added_beside_the_other_settings():
    tree = ElementTree.fromstring(with_code_page(MANIFEST, "zh-TW"))
    settings = tree.find(".//{urn:schemas-microsoft-com:asm.v3}windowsSettings")
    assert settings.findtext(f"{{{NAMESPACE}}}activeCodePage") == "zh-TW"
    assert len(settings) == 2


@pytest.mark.parametrize(
    "manifest", [b"<assembly/>", with_code_page(MANIFEST, "zh-TW")]
)
def test_a_manifest_it_cannot_change_is_an_error(manifest):
    with pytest.raises(ValueError):
        with_code_page(manifest, "zh-CN")
