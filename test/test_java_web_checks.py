"""HTML responses, file resources, keys in the source and login cookies.

``//~D226`` marks the line of an expected finding. Every other line is quiet.
"""

import re

import pytest

pytest.importorskip("tree_sitter_java")

from skylos.visitors.languages.java import scan_java_file

RULES = {
    "html": {"SKY-D226"},
    "files": {"SKY-D215"},
    "keys": {"SKY-D207", "SKY-D384", "SKY-D388"},
    "cookies": {"SKY-D252"},
}
PROJECTS = {
    "html": {
        "src/main/java/a/H.java": """\
package a;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.*;
import org.springframework.web.util.HtmlUtils;
import org.apache.commons.text.StringEscapeUtils;
import java.util.*;
@RestController
public class H {
  @GetMapping("/1") public String a1(@RequestParam String q) { return "<b>" + q + "</b>"; } //~D226
  @GetMapping("/2") public String a2(@RequestParam String q) { return "Hello " + q; }
  @GetMapping("/3") public String a3(@RequestParam String q) { return q; }
  @GetMapping(value = "/4", produces = "application/json") public String a4(@RequestParam String q) { return "<b>" + q + "</b>"; }
  @GetMapping(value = "/5", produces = MediaType.TEXT_PLAIN_VALUE) public String a5(@RequestParam String q) { return "<b>" + q; }
  @GetMapping(value = "/6", produces = MediaType.TEXT_HTML_VALUE) public String a6(@RequestParam String q) { return "Hello " + q; } //~D226
  @GetMapping(value = "/7", produces = {"text/html;charset=UTF-8"}) public String a7(@RequestParam String q) { return q; } //~D226
  @GetMapping("/8") public String a8(@RequestParam String q) { return "<b>" + HtmlUtils.htmlEscape(q) + "</b>"; }
  @GetMapping("/9") public String a9(@RequestParam String q) { return "<b>" + StringEscapeUtils.escapeHtml4(q) + "</b>"; }
  @GetMapping("/10") public String b0(@RequestParam int q) { return "<b>" + q + "</b>"; }
  @GetMapping("/11") public String b1(@RequestParam String q) { String html = "<p>"; html += q; return html; } //~D226
  @GetMapping("/12") public String b2(@RequestParam String q) { StringBuilder sb = new StringBuilder(); sb.append("<li>").append(q); return sb.toString(); } //~D226
  @GetMapping("/13") public String b3(@RequestParam String q) { return String.format("<h1>%s</h1>", q); } //~D226
  @GetMapping("/14") public String b4(@RequestParam String q) { return "<xml><name>" + q + "</name></xml>"; }
  @GetMapping("/15") public String b5(@RequestParam String q) { return "<b>fixed</b>"; }
  @GetMapping("/16") public List<String> b6(@RequestParam String q) { return List.of("<b>" + q); }
  @GetMapping("/17") public ResponseEntity<String> b7(@RequestParam String q) { return ResponseEntity.ok("<b>" + q); } //~D226
  @GetMapping("/18") public ResponseEntity<String> b8(@RequestParam String q) { return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body("<b>" + q); }
  @GetMapping("/19") public ResponseEntity<String> b9(@RequestParam String q) { return new ResponseEntity<>("<b>" + q, HttpStatus.OK); } //~D226
  @GetMapping("/20") public ResponseEntity<String> c0(@RequestParam String q) { HttpHeaders h = new HttpHeaders(); return new ResponseEntity<>("<b>" + q, h, HttpStatus.OK); }
  @GetMapping("/21") public ResponseEntity<String> c1(@RequestParam String q) { return ResponseEntity.ok().header("Content-Type", "text/plain").body("<b>" + q); }
  @GetMapping("/22") public ResponseEntity<byte[]> c2(@RequestParam String q) { return ResponseEntity.ok().body(q.getBytes()); }
  @GetMapping("/23") public String c3(@RequestParam String q) { List.of("a").forEach(x -> { System.out.println(x); }); java.util.function.Supplier<String> s = () -> { return "<b>" + q; }; return "ok"; }
  @GetMapping("/24") public String c4(@RequestParam String q) { String log = "<b>" + q; return "Hello " + q; }
  @GetMapping("/25") public Object c5(@RequestParam String q) { return "<b>" + q; } //~D226
  public String helper(String q) { return "<b>" + q; }
  @ExceptionHandler public String c6(Exception q) { return "<b>" + q.getMessage(); }
}
""",
        "src/main/java/a/V.java": """\
package a;
import org.springframework.stereotype.Controller;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
@Controller
public class V {
  @GetMapping("/1") public String a1(@RequestParam String q) { return "<b>" + q + "</b>"; }
  @GetMapping("/2") @ResponseBody public String a2(@RequestParam String q) { return "<b>" + q + "</b>"; } //~D226
  @GetMapping("/3") public @ResponseBody String a3(@RequestParam String q) { return "<b>" + q + "</b>"; } //~D226
  @GetMapping("/4") public ResponseEntity<String> a4(@RequestParam String q) { return ResponseEntity.ok("<b>" + q + "</b>"); } //~D226
  @RequestMapping(value = "/5", produces = "text/html") public ResponseEntity<String> a5(@RequestParam String q) { return ResponseEntity.ok(q); } //~D226
}
""",
        "src/main/java/a/J.java": """\
package a;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping(value = "/j", produces = "application/json")
public class J {
  @GetMapping("/1") public String a1(@RequestParam String q) { return "<b>" + q + "</b>"; }
  @GetMapping(value = "/2", produces = "text/html") public String a2(@RequestParam String q) { return "<b>" + q + "</b>"; } //~D226
}
""",
        "src/main/java/a/X.java": """\
package a;
import javax.ws.rs.*;
import javax.ws.rs.core.*;
@Path("/x")
public class X {
  @GET @Produces("text/html") public String a1(@QueryParam("q") String q) { return "Hi " + q; } //~D226
  @GET @Produces(MediaType.APPLICATION_JSON) public String a2(@QueryParam("q") String q) { return "<b>" + q; }
  @GET public String a3(@QueryParam("q") String q) { return "<b>" + q; }
}
""",
    },
    "files": {
        "src/main/java/a/F.java": """\
package a;
import org.springframework.core.io.*;
import org.springframework.web.bind.annotation.*;
import java.io.*;
import java.nio.file.*;
@RestController
public class F {
  @GetMapping("/1") public Resource a1(@RequestParam String q) { return new FileSystemResource("/d/" + q); } //~D215
  @GetMapping("/2") public Resource a2(@RequestParam String q) { return new FileSystemResource("/d/a.txt"); }
  @GetMapping("/3") public Resource a3(@RequestParam int q) { return new FileSystemResource("/d/" + q); }
  @GetMapping("/4") public Resource a4(@RequestParam String q) throws IOException { Path f = Paths.get("/d").resolve(q).normalize(); if (!f.startsWith("/d")) { throw new IOException(); } return new FileSystemResource(f); }
  @GetMapping("/5") public Resource a5(@RequestParam String q) { return new PathResource("/d/" + q); } //~D215
  @GetMapping("/6") public Resource a6(@RequestParam String q) { return new ByteArrayResource(q.getBytes()); }
}
""",
    },
    "keys": {
        "src/main/java/a/K.java": """\
package a;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.util.*;
import java.security.*;
import com.auth0.jwt.algorithms.Algorithm;
import io.jsonwebtoken.security.Keys;
public class K {
  private static final String KEY = "0123456789abcdef"; private static final byte[] RAW = {1, 2, (byte) 0x93, -4}; private static final String EMPTY = "";
  private final String env = System.getenv("K"); private String mutable = "0123456789abcdef"; private static final byte[] BUF = new byte[16];
  @org.springframework.beans.factory.annotation.Value("${k}") private String injected = "0123456789abcdef";
  Object a1() throws Exception { return new SecretKeySpec("0123456789abcdef".getBytes(), "AES"); } //~D388
  Object a2() throws Exception { return new SecretKeySpec(KEY.getBytes("UTF-8"), "AES"); } //~D388
  Object a3() throws Exception { return new SecretKeySpec(RAW, "AES"); } //~D388
  Object a4() throws Exception { return new SecretKeySpec(env.getBytes(), "AES"); }
  Object a5() throws Exception { return new SecretKeySpec(mutable.getBytes(), "AES"); }
  Object a6(String k) throws Exception { return new SecretKeySpec(k.getBytes(), "AES"); }
  Object a7() throws Exception { return new SecretKeySpec(injected.getBytes(), "AES"); }
  Object a8() throws Exception { byte[] k = new byte[16]; new SecureRandom().nextBytes(k); return new SecretKeySpec(k, "AES"); }
  Object a9() throws Exception { byte[] k = {0, 1, 2}; new SecureRandom().nextBytes(k); return new SecretKeySpec(k, "AES"); }
  Object b0() throws Exception { byte[] k = "0123456789abcdef".getBytes(); return new SecretKeySpec(k, "AES"); } //~D388
  Object b1() throws Exception { return new SecretKeySpec(Base64.getDecoder().decode("MDEyMzQ1Njc4OWFiY2RlZg=="), "AES"); } //~D388
  Object b2() throws Exception { return new DESKeySpec("01234567".getBytes()); } //~D388
  Object b3() { return Algorithm.HMAC256("secret"); } //~D388
  Object b4(String s) { return Algorithm.HMAC256(s); }
  Object b5() { return Keys.hmacShaKeyFor(KEY.getBytes()); } //~D388
  Object b6() throws Exception { return new SecretKeySpec(EMPTY.getBytes(), "AES"); }
  Object b7() throws Exception { return new IvParameterSpec("0123456789abcdef".getBytes()); }
  Object b8(String KEY) throws Exception { return new SecretKeySpec(KEY.getBytes(), "AES"); }
  Object b9() throws Exception { return new SecretKeySpec(BUF, "AES"); }
  Object c0() throws Exception { String z = "a"; z = env; return new SecretKeySpec(z.getBytes(), "AES"); }
  private static final String ALG = "AES/ECB/PKCS5Padding"; static String OTHER = "AES/ECB/PKCS5Padding";
  Object c6() throws Exception { return Cipher.getInstance(ALG); } //~D384
  Object c7(String ALG) throws Exception { return Cipher.getInstance(ALG); }
  Object c8() throws Exception { return Cipher.getInstance(OTHER); }
  Object c1() throws Exception { return Cipher.getInstance("DES/CBC/PKCS5Padding"); } //~D207
  Object c2() throws Exception { return Cipher.getInstance("DES/ECB/PKCS5Padding"); } //~D384
  Object c3() throws Exception { return Cipher.getInstance("DESede/CBC/PKCS5Padding"); }
  Object c4() throws Exception { return Cipher.getInstance("DES"); } //~D207
  Object c5() throws Exception { return KeyGenerator.getInstance("AES/CBC"); }
}
""",
        "src/main/java/a/O.java": """\
package a;
import com.vendor.SecretKeySpec;
public class O { Object a() { return new SecretKeySpec("0123456789abcdef".getBytes(), "AES"); } }
""",
        "src/test/java/a/KTest.java": """\
package a;
import javax.crypto.spec.*;
public class KTest { Object a() { return new SecretKeySpec("0123456789abcdef".getBytes(), "AES"); } }
""",
    },
    "cookies": {
        "src/main/java/a/C.java": """\
package a;
import javax.servlet.http.*;
public class C {
  static final String NAME = "SESSION";
  void a1(HttpServletResponse res, String id) { Cookie c = new Cookie("JSESSIONID", id); res.addCookie(c); } //~D252
  void a2(HttpServletResponse res, String id) { Cookie c = new Cookie("JSESSIONID", id); c.setSecure(true); res.addCookie(c); }
  void a3(HttpServletResponse res, String id) { Cookie c = new Cookie("theme", id); res.addCookie(c); }
  void a4(HttpServletResponse res, String id) { Cookie c = new Cookie("sid", id); harden(c); res.addCookie(c); }
  void a5(HttpServletResponse res, String id) { res.addCookie(new Cookie("access_token", id)); } //~D252
  void a6(HttpServletResponse res, String id) { Cookie c = new Cookie("sid", ""); c.setMaxAge(0); res.addCookie(c); }
  void a7(HttpServletResponse res, String id) { Cookie c = new Cookie("sid", null); res.addCookie(c); }
  void a8(HttpServletResponse res, String id) { Cookie c = new Cookie(NAME, id); c.setHttpOnly(true); c.setPath("/"); res.addCookie(c); } //~D252
  void a9(HttpServletResponse res, String id, boolean s) { Cookie c = new Cookie("sid", id); c.setSecure(s); res.addCookie(c); }
  void b0(HttpServletResponse res, String id) { Cookie c = new Cookie("sid", id); c.setSecure(false); res.addCookie(c); } //~D252
  void b1(HttpServletResponse res, String id) { Cookie c = new Cookie("sid", id); if (id != null) { c.setSecure(true); } res.addCookie(c); }
  void b2(HttpServletResponse res, HttpServletRequest r) { for (Cookie c : r.getCookies()) { res.addCookie(c); } }
  Cookie b3(String id) { Cookie c = new Cookie("sid", id); return c; }
  void b4(HttpServletResponse res, String id) { Cookie c = new Cookie("sid", id); Cookie d = c; d.setSecure(true); res.addCookie(c); }
  void b5(HttpServletResponse res, String id) { Cookie c = new Cookie("sid", id); c.setMaxAge(0); res.addCookie(c); }
  void harden(Cookie c) { c.setSecure(true); }
}
""",
    },
}


def scan(path, rules):
    findings = scan_java_file(str(path), {})[7]
    return sorted(
        (finding["line"], finding["rule_id"])
        for finding in findings
        if finding["rule_id"] in rules
    )


def marks(source):
    return [
        (number, f"SKY-{rule}")
        for number, line in enumerate(source.splitlines(), 1)
        for rule in re.findall(r"//~(D\d+)", line)
    ]


@pytest.mark.parametrize(
    "project, name",
    [(project, name) for project in PROJECTS for name in PROJECTS[project]],
)
def test_findings_are_on_the_marked_lines(tmp_path, project, name):
    path = tmp_path / name
    path.parent.mkdir(parents=True)
    path.write_text(PROJECTS[project][name], encoding="utf-8")
    assert scan(path, RULES[project]) == marks(PROJECTS[project][name])
