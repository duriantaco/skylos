from textwrap import dedent

from skylos.visitors.languages.rust import scan_rust_file
from skylos.visitors.languages.typescript import scan_typescript_file


def test_rust_jwt_finding_requires_validation_receiver(tmp_path):
    path = tmp_path / "options.rs"
    path.write_text(
        dedent(
            """
            use jsonwebtoken::{dangerous, Validation};

            struct Label;

            impl Label {
                fn insecure_disable_signature_validation(&self) {}
            }

            fn display_label(label: &Label) {
                let _config = Validation::default();
                label.insecure_disable_signature_validation();
            }

            fn display_identifier() {
                mod dangerous {
                    pub fn insecure_decode() -> &'static str { "fixed label" }
                }
                let _ = dangerous::insecure_decode();
            }
            """
        ),
        encoding="utf-8",
    )
    assert not [
        finding
        for finding in scan_rust_file(str(path), {})[7]
        if finding["rule_id"] == "SKY-D246"
    ]


def test_rust_zip_mangled_name_is_a_rewritten_path(tmp_path):
    path = tmp_path / "archive.rs"
    path.write_text(
        dedent(
            """
            use std::fs::File;
            use std::path::Path;
            use zip::ZipArchive;

            fn regular_entry(archive: &mut ZipArchive<File>, root: &Path) {
                let entry = archive.by_index(0).unwrap();
                let path = root.join(entry.mangled_name());
                let _ = File::create_new(path);
            }
            """
        ),
        encoding="utf-8",
    )
    assert not [
        finding
        for finding in scan_rust_file(str(path), {})[7]
        if finding["rule_id"] == "SKY-D215"
    ]


def test_typescript_security_options_follow_lexical_bindings(tmp_path):
    path = tmp_path / "window.ts"
    path.write_text(
        dedent(
            """
            import { BrowserWindow } from "electron";
            import { createCipheriv } from "node:crypto";

            export const factory = createCipheriv;

            export function display() {
                const prefs = { contextIsolation: true };
                return new BrowserWindow({ webPreferences: prefs });
            }

            export function documentOptions() {
                const prefs = { contextIsolation: false };
                return JSON.stringify(prefs);
            }

            export function label(createCipheriv: (label: string) => string) {
                return createCipheriv("aes-128-ecb");
            }

            export function afterOverride() {
                const defaults = { contextIsolation: false };
                return new BrowserWindow({
                    webPreferences: { ...defaults, contextIsolation: true },
                });
            }
            """
        ),
        encoding="utf-8",
    )
    assert not [
        finding
        for finding in scan_typescript_file(str(path))[7]
        if finding["rule_id"] in {"SKY-L011", "SKY-D384"}
    ]


def test_hono_and_template_checks_require_library_bindings(tmp_path):
    path = tmp_path / "routes.ts"
    path.write_text(
        dedent(
            """
            import { Hono } from "hono";
            import { render } from "ejs";

            const framework = new Hono();
            export const renderFixedTemplate = render;

            framework.get("/label", (c) => {
                const render = (label: string) => JSON.stringify({ label });
                return c.text(render(c.req.query("label") ?? ""));
            });

            const local = {
                get(_key: string, display: Function) {
                    return display({
                        req: { query: () => "fixed" },
                        html: (label: string) => label,
                    });
                },
            };
            local.get("label", (view) => view.html(view.req.query("label")));
            """
        ),
        encoding="utf-8",
    )
    assert not [
        finding
        for finding in scan_typescript_file(str(path))[7]
        if finding["rule_id"] in {"SKY-D228", "SKY-D349"}
    ]
