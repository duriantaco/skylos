"""Weak hashes, weak random, accepted certificates and XML resolvers in C#.

Each case is the members of one class. A case is reported only when the code
itself shows the security use.
"""

from __future__ import annotations

import pytest

from skylos.visitors.languages.csharp.danger import scan_danger

PROGRAM = """
using System; using System.IO; using System.Linq; using System.Net;
using System.Net.Http; using System.Net.Security;
using System.Security.Cryptography; using System.Text; using System.Xml;
namespace Shop;
public class Service
{
    private static readonly Random _rnd = new();
    private readonly MD5 _md5 = MD5.Create();
    private readonly string[] _apiKeys;
    private readonly Options _options;
%MEMBERS%
}
"""


def _rules(members: str, file: str = "Service.cs") -> list[str]:
    source = PROGRAM.replace("%MEMBERS%", members)
    return [finding["rule_id"] for finding in scan_danger(file, source)]


REPORTED = {
    "md5 static": (
        "SKY-D207",
        """public string Login(string password) {
var h = MD5.HashData(Encoding.UTF8.GetBytes(password)); return Find(h);
}""",
    ),
    "md5 create": (
        "SKY-D207",
        """public string Login(string password) {
using var md5 = MD5.Create(); var b = Encoding.UTF8.GetBytes(password); var h = md5.ComputeHash(b); return Find(h);
}""",
    ),
    "md5 using block": (
        "SKY-D207",
        """public string Login(User user, string salt) {
using (var md5 = MD5.Create())
{
 var h = md5.ComputeHash(Encoding.UTF8.GetBytes(user.Password + salt)); return Find(h);
}
}""",
    ),
    "sha1 provider": (
        "SKY-D208",
        """public string Check(string pwd) {
var sha = new SHA1CryptoServiceProvider(); return Convert.ToBase64String(sha.ComputeHash(Encoding.UTF8.GetBytes(pwd)));
}""",
    ),
    "sha1 managed chain": (
        "SKY-D208",
        """public string Check(string pwd) {
return Convert.ToBase64String(new SHA1Managed().ComputeHash(Encoding.UTF8.GetBytes(pwd)));
}""",
    ),
    "stored as password": (
        "SKY-D208",
        """public string Save(string pw, Info info) {
info.Password = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(pw)));
}""",
    ),
    "method name": (
        "SKY-D207",
        """public string HashPassword(string input) {
using var md5 = MD5.Create(); return Convert.ToHexString(md5.ComputeHash(Encoding.UTF8.GetBytes(input)));
}""",
    ),
    "arrow": (
        "SKY-D207",
        "public static string HashPassword(string s) => Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(s)));",
    ),
    "field hasher": (
        "SKY-D207",
        """public string Login(string password) {
return Convert.ToHexString(_md5.ComputeHash(Encoding.UTF8.GetBytes(password)));
}""",
    ),
    "api secret": (
        "SKY-D207",
        """public string Sign(string body) {
var text = body + _options.ApiSecret; return Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(text)));
}""",
    ),
    "access token": (
        "SKY-D208",
        """public string Find(string accessToken) {
return Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(accessToken)));
}""",
    ),
    "qualified": (
        "SKY-D207",
        """public string Login(string password) {
var h = System.Security.Cryptography.MD5.HashData(Encoding.UTF8.GetBytes(password)); return Find(h);
}""",
    ),
    "rand token var": (
        "SKY-D250",
        """public string Make(string input) {
var token = new Random().Next().ToString("x"); return Save(token);
}""",
    ),
    "rand arrow method": (
        "SKY-D250",
        """public string Token() => new Random().Next().ToString("x");""",
    ),
    "rand method": (
        "SKY-D250",
        """public string GenerateToken(string input) {
var r = new Random(); return r.Next(100000, 999999).ToString();
}""",
    ),
    "rand linq": (
        "SKY-D250",
        """public string GeneratePassword(int n) {
var random = new Random();
return new string(Enumerable.Repeat(Chars, 8).Select(s => s[random.Next(s.Length)]).ToArray());
}""",
    ),
    "rand loop": (
        "SKY-D250",
        """public string Reset(User user) {
var password = "";
for (var i = 0; i < 8; i++)
{
 password += Chars[_rnd.Next(Chars.Length)];
}
user.Set(password);
}""",
    ),
    "rand builder": (
        "SKY-D250",
        """public string CreatePassword(int n) {
var sb = new StringBuilder();
for (var i = 0; i < 8; i++)
{
 sb.Append(Chars[_rnd.Next(Chars.Length)]);
}
return sb.ToString();
}""",
    ),
    "rand bytes": (
        "SKY-D250",
        """public string Make(User user) {
var b = new byte[32];
Random.Shared.NextBytes(b);
user.ResetToken = Convert.ToBase64String(b);
}""",
    ),
    "rand array": (
        "SKY-D250",
        """public string Make(string input) {
var chars = new char[8];
for (int i = 0; i < 8; i++) chars[i] = Chars[_rnd.Next(62)];
var apiKey = new string(chars);
Save(apiKey);
}""",
    ),
    "rand session": (
        "SKY-D250",
        """public string Make(string input) {
var sessionId = Random.Shared.NextInt64().ToString();
Save(sessionId);
}""",
    ),
    "rand otp": (
        "SKY-D250",
        """public string SendOtp(string input) {
var otp = new Random().Next(1000, 9999);
Sms(otp);
}""",
    ),
    "rand initializer": (
        "SKY-D250",
        """public User Make(string name) {
return new User { Name = name, Token = new Random().Next().ToString() };
}""",
    ),
    "rand target typed": (
        "SKY-D250",
        """public string Make(string input) {
Random r = new();
var token = r.Next().ToString();
Save(token);
}""",
    ),
    "rand seed": (
        "SKY-D250",
        """public string Make(string input) {
var r = new Random(DateTime.Now.Millisecond);
var token = r.Next().ToString();
Save(token);
}""",
    ),
    "rand seed2": (
        "SKY-D250",
        """public string Make(string input) {
var r = new Random(Guid.NewGuid().GetHashCode());
var token = r.Next().ToString();
Save(token);
}""",
    ),
    "tls lambda": (
        "SKY-D210",
        """public HttpClientHandler C() {
var h = new HttpClientHandler();
h.ServerCertificateCustomValidationCallback = (a, b, c, d) => true;
return h;
}""",
    ),
    "tls init": (
        "SKY-D210",
        "HttpClient Insecure() => new HttpClient(new HttpClientHandler { ServerCertificateCustomValidationCallback = (a, b, c, d) => true });",
    ),
    "tls danger": (
        "SKY-D210",
        "HttpClient Insecure() => new HttpClient(new HttpClientHandler { ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator });",
    ),
    "tls spm": (
        "SKY-D210",
        """public string C(string input) {
ServicePointManager.ServerCertificateValidationCallback += (sender, cert, chain, errors) => true;
}""",
    ),
    "tls delegate": (
        "SKY-D210",
        """public string C(string input) {
ServicePointManager.ServerCertificateValidationCallback = delegate { return true; };
}""",
    ),
    "tls delegate2": (
        "SKY-D210",
        """public string C(string input) {
ServicePointManager.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback(delegate (object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { return true; });
}""",
    ),
    "tls block": (
        "SKY-D210",
        """public string C(string input) {
ServicePointManager.ServerCertificateValidationCallback = (s, c, ch, e) => { return true; };
}""",
    ),
    "tls group": (
        "SKY-D210",
        """public string C(string input) {
ServicePointManager.ServerCertificateValidationCallback = AcceptAll;
} private static bool AcceptAll(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { return true; }""",
    ),
    "tls group arrow": (
        "SKY-D210",
        """public string C(string input) {
ServicePointManager.ServerCertificateValidationCallback = AcceptAll;
} private static bool AcceptAll(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) => true;""",
    ),
    "tls sslstream": (
        "SKY-D210",
        """public string C(TcpClient client) {
var s = new SslStream(client.GetStream(), false, (a, b, c, d) => true, null);
}""",
    ),
    "tls options": (
        "SKY-D210",
        """public string C(string host) {
var o = new SslClientAuthenticationOptions { TargetHost = host, RemoteCertificateValidationCallback = (a, b, c, d) => true };
}""",
    ),
    "xml init": (
        "SKY-D236",
        "public void X(Stream s) { var d = new XmlDocument { XmlResolver = new XmlUrlResolver() }; d.Load(s); }",
    ),
    "xml assign": (
        "SKY-D236",
        """public void X(string xml) {
var d = new XmlDocument();
d.XmlResolver = new XmlUrlResolver();
d.LoadXml(xml);
}""",
    ),
    "xml typed": (
        "SKY-D236",
        """public void X(string xml) {
XmlDocument d = new();
d.XmlResolver = new XmlUrlResolver();
d.LoadXml(xml);
}""",
    ),
    "xml reader text": (
        "SKY-D236",
        """public void X(Stream s) {
var d = new XmlDocument() { XmlResolver = new XmlUrlResolver() };
var r = new StreamReader(s);
var t = r.ReadToEnd();
d.LoadXml(t);
}""",
    ),
}


@pytest.mark.parametrize("case", REPORTED)
def test_evident_security_use_is_reported(case: str) -> None:
    rule, members = REPORTED[case]

    assert _rules(members) == [rule]


QUIET = {
    "md5 etag": """public string ETag(byte[] content) {
return Convert.ToHexString(MD5.HashData(content));
}""",
    "md5 cache key": """public string CacheKey(string userName, string accessToken) {
return Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(userName + accessToken)));
}""",
    "md5 cachekey var": """public string Get(string accessToken) {
var cacheKey = Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(accessToken))); return Find(cacheKey);
}""",
    "md5 email": """public string Gravatar(string email) {
return Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(email.Trim().ToLower())));
}""",
    "md5 stream token": """public string Sum(Stream stream, CancellationToken cancellationToken) {
return await MD5.HashDataAsync(stream, cancellationToken);
}""",
    "md5 parser token": """public string Sum(string token) {
return MD5.HashData(Encoding.UTF8.GetBytes(token));
}""",
    "sha256": """public string HashPassword(string password) {
return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(password)));
}""",
    "replaced hasher": """public string HashPassword(string password) {
HashAlgorithm h = MD5.Create(); h = SHA256.Create(); return Convert.ToHexString(h.ComputeHash(Encoding.UTF8.GetBytes(password)));
}""",
    "pwned": """public string IsPwned(string password) {
var h = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(password))); return h;
}""",
    "file name": """public string Get(string userName) {
var usernameHash = Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(userName))); return usernameHash;
}""",
    "password policy": """public string Get(int passwordLength) {
return MD5.HashData(Encoding.UTF8.GetBytes(_options.PasswordPolicy + passwordLength));
}""",
    "rand jitter": """public string Refresh(string input) {
var delay = Random.Shared.Next(0, 100); await Task.Delay(delay); var token = await Fetch(); return token;
}""",
    "rand pick key": """public string Pick(string input) {
var apiKey = _apiKeys[_rnd.Next(_apiKeys.Length)]; return Use(apiKey);
}""",
    "rand pick key2": """public string Pick(string input) {
var index = _rnd.Next(_apiKeys.Length); var apiKey = _apiKeys[index]; return Use(apiKey);
}""",
    "rand id in jwt": """public string Issue(User user) {
var n = _rnd.Next(); var token = _jwt.Create(user, n); return token;
}""",
    "rand secure": """public string GenerateToken(string input) {
var b = new byte[32]; RandomNumberGenerator.Fill(b); return Convert.ToBase64String(b);
}""",
    "rand secure rng var": """public string GenerateToken(string input) {
using var random = RandomNumberGenerator.Create(); var b = new byte[32]; random.GetBytes(b); return Convert.ToBase64String(b);
}""",
    "rand secure int": """public string GeneratePassword(string input) {
var password = new char[8]; for (int i = 0; i < 8; i++) password[i] = Chars[RandomNumberGenerator.GetInt32(62)]; return new string(password);
}""",
    "rand length": """public string GeneratePassword(string input) {
var n = _rnd.Next(12, 20); var password = new char[n]; for (int i = 0; i < n; i++) password[i] = Chars[RandomNumberGenerator.GetInt32(62)]; return new string(password);
}""",
    "rand shuffle": """public string GeneratePassword(string input) {
var chars = Secure(12); var password = new string(chars.OrderBy(_ => _rnd.Next()).ToArray()); return password;
}""",
    "rand color": """public string Color(string input) {
var r = new Random(); return $"#{r.Next(0x1000000):X6}";
}""",
    "rand lexer": """public string NextToken(string input) {
return _rnd.Next().ToString();
}""",
    "rand token count": """public string Make(string input) {
var tokenCount = _rnd.Next(5); return Fill(tokenCount);
}""",
    "rand in unrelated": """public string Make(Config config) {
var page = _rnd.Next(5); var token = config.Token; return Get(page, token);
}""",
    "rand expiry": """public string Make(string input) {
var tokenExpiry = DateTime.Now.AddMinutes(_rnd.Next(5)); return Get(tokenExpiry);
}""",
    "own random": """public class Random { public int Next() => 4; } public string GenerateToken(string input) {
var r = new Random(); return r.Next().ToString();
}""",
    "tls checked": """public string C(HttpClientHandler h) {
h.ServerCertificateCustomValidationCallback = (a, b, c, d) => d == SslPolicyErrors.None;
}""",
    "tls checked block": """public string C(HttpClientHandler h) {
h.ServerCertificateCustomValidationCallback = (a, b, c, d) => { if (d != SslPolicyErrors.None) return Pinned(b); return true; };
}""",
    "tls option": """public string C(HttpClientHandler h) {
if (_options.IgnoreSslErrors)
{
 h.ServerCertificateCustomValidationCallback = (a, b, c, d) => true;
}
}""",
    "tls option inline": """public string C(HttpClientHandler h) {
if (_options.IgnoreSslErrors) h.ServerCertificateCustomValidationCallback = (a, b, c, d) => true;
}""",
    "tls option else": """public string C(HttpClientHandler h) {
if (_options.VerifyCertificate)
{
 Log();
}
else
{
 h.ServerCertificateCustomValidationCallback = (a, b, c, d) => true;
}
}""",
    "tls dev": """public string C(HttpClientHandler h, IHostEnvironment env) {
if (env.IsDevelopment())
{
 h.ServerCertificateCustomValidationCallback = (a, b, c, d) => true;
}
}""",
    "tls debug": """public string C(HttpClientHandler h) {

#if DEBUG
 h.ServerCertificateCustomValidationCallback = (a, b, c, d) => true;
#endif

}""",
    "tls null": """public string C(HttpClientHandler h) {
h.ServerCertificateCustomValidationCallback = null;
}""",
    "tls group ok": """public string C(string input) {
ServicePointManager.ServerCertificateValidationCallback = Check;
} private static bool Check(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { return e == SslPolicyErrors.None; }""",
    "tls false": """public string C(HttpClientHandler h) {
h.ServerCertificateCustomValidationCallback = (a, b, c, d) => false;
}""",
    "tls compare": """public string C(HttpClientHandler h) {
if (h.ServerCertificateCustomValidationCallback == null) return 1;
}""",
    "xml null": """public void X(Stream s) {
var d = new XmlDocument { XmlResolver = null }; d.Load(s);
}""",
    "xml default": """public void X(Stream s) {
var d = new XmlDocument(); d.Load(s);
}""",
    "xml reset": """public void X(Stream s) {
var d = new XmlDocument { XmlResolver = new XmlUrlResolver() }; d.XmlResolver = null; d.Load(s);
}""",
    "xml reader": """public void X(Stream s) {
var d = new XmlDocument { XmlResolver = new XmlUrlResolver() }; d.Load(XmlReader.Create(s));
}""",
    "xml reader var": """public void X(Stream s) {
var d = new XmlDocument { XmlResolver = new XmlUrlResolver() }; var r = XmlReader.Create(s); d.Load(r);
}""",
    "xml own file": """public void X(Stream s) {
var d = new XmlDocument { XmlResolver = new XmlUrlResolver() }; d.Load("config.xml");
}""",
    "xml set after": """public void X(Stream s) {
var d = new XmlDocument(); d.Load(s); d.XmlResolver = new XmlUrlResolver();
}""",
    "xml other branch": """public void X(Stream s, bool local) {
var d = new XmlDocument(); if (local) { d.XmlResolver = new XmlUrlResolver(); d.Load("a.xml"); } else { d.Load(s); }
}""",
    "xml own resolver": """public void X(Stream s) {
var d = new XmlDocument { XmlResolver = new LocalResolver() }; d.Load(s);
}""",
}


@pytest.mark.parametrize("case", QUIET)
def test_other_use_is_quiet(case: str) -> None:
    assert _rules(QUIET[case]) == []


@pytest.mark.parametrize(
    ("folder", "expected"),
    [
        ("tests/Shop", []),
        ("Shop.Tests", []),
        ("Shop.IntegrationTests/Web", []),
        ("ShopTest", []),
        ("Shop", ["SKY-D250"]),
        ("Latest", ["SKY-D250"]),
        ("Shop.Testing", ["SKY-D250"]),
        ("Contests", ["SKY-D250"]),
    ],
)
def test_test_projects_are_left_alone(folder: str, expected: list[str]) -> None:
    _, members = REPORTED["rand token var"]

    assert _rules(members, f"{folder}/Service.cs") == expected
