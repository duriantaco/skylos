"""D251: members that hand back what an object was built from show the
credential. The answers of the same objects do not."""

import ast
import textwrap

import pytest

from skylos.rules.danger.danger_logging import scan

HEADER = '''
import os, subprocess
import boto3, furl, httpx, requests, yarl
from email.mime.text import MIMEText
from functools import cached_property
from requests.structures import CaseInsensitiveDict
from sqlalchemy.engine import URL
from urllib.parse import urlparse, urlsplit
from urllib.request import Request
from app import Client, Mailer, Sheet, connect, open_session

class Connection:
    kind = "db"
    headers = ["id", "title"]

    def __init__(self, host, password):
        self.host = host
        self.rows = []
        self._open(password)

    def _open(self, password):
        self.session = open_session(password)
        self.user = "app"
        self._value = password

    def where(self, **extra):
        return {"host": self.host, **extra}

    def opened_with(self):
        return self._value

    def merged(self, **extra):
        return {"key": self._value, **extra}

    @cached_property
    def auth(self):
        return {"Authorization": f"Bearer {self._value}"}

    @cached_property
    def label(self):
        return self.host.upper()

class Replica(Connection):
    def __init__(self, password):
        super().__init__("replica", password)
        self.lag = 0

    def read(self):
        return self.opened_with()

class Cache(Connection):
    def opened_with(self):
        return self.user

def main():
    token = os.environ["API_TOKEN"]
    headers = {"Authorization": token, "X-Trace": "1"}
'''


def _reports(body):
    source = HEADER + textwrap.indent(textwrap.dedent(body), "    ")
    return bool(scan(ast.parse(source), {"filename": "app.py"}))


@pytest.mark.parametrize(
    "body",
    [
        "print(Request('https://h', headers=headers).headers)",
        "print(Request('https://h', headers=headers).header_items())",
        "print(requests.Request('GET', 'https://h', headers=headers).prepare().headers)",
        "print(httpx.Request('GET', 'https://h', headers=headers).headers)",
        "print(urlparse(f'https://u:{token}@h/p').geturl())",
        "print(yarl.URL(f'https://u:{token}@h/p').human_repr())",
        "print(furl.furl(f'https://u:{token}@h/p').tostr())",
        "print(URL.create('postgresql', password=token).render_as_string(hide_password=False))",
        "print(URL.create('postgresql', password=token).render_as_string(False))",
        "print(MIMEText(f'Your key is {token}').as_string())",
        "print(MIMEText(f'Your key is {token}').as_bytes())",
        "print(subprocess.Popen(['curl', '-u', token]).args)",
        "print(subprocess.CompletedProcess(['curl', '-u', token], 0).args)",
        "for value in CaseInsensitiveDict(headers).values():\n    print(value)",
        "for name, value in CaseInsensitiveDict(headers).items():\n    print(value)",
        "print(CaseInsensitiveDict(headers)['Authorization'])",
        "print(Connection('db', token)._value)",
        "print(Connection('db', token).opened_with())",
        "print(Connection('db', token).merged(a=1))",
        "print(Connection('db', token).where(key=token))",
        "print(Connection('db', token).auth)",
        "print(Replica(token).opened_with())",
        "print(Replica(token).read())",
        "print(Replica(token).auth)",
        "print(Cache('db', token).auth)",
    ],
)
def test_what_was_put_in_is_reported(body):
    assert _reports(body)


@pytest.mark.parametrize(
    "body",
    [
        "print(requests.Request('GET', 'https://h', headers=headers).prepare())",
        "print(requests.Request('GET', 'https://h', headers=headers).prepare().method)",
        "print(requests.Request('GET', 'https://h', headers=headers).prepare().headers['Accept'])",
        "print(requests.get('https://h', headers=headers).headers)",
        "print(Client(token=token).last_response.headers)",
        "print(Client(token=token).get('/x').headers)",
        "print(Client(token=token).url, Client(token=token).base_url)",
        "print(Mailer(password=token).message.as_string())",
        "print(Mailer(password=token).build('hello').as_string())",
        "print(Sheet(connect(password=token)).headers)",
        "print(Sheet(boto3.client('s3', aws_secret_access_key=token)).headers)",
        "print(urlsplit(f'https://u:{token}@h/p')._replace(netloc='h').path)",
        "print(URL.create('postgresql', password=token).render_as_string())",
        "print(URL.create('postgresql', password=token).render_as_string(hide_password=True))",
        "process = subprocess.Popen(['curl', '-u', token])\nprint(process.returncode, process.pid)",
        "process = subprocess.Popen(['curl', '-u', token])\nout, err = process.communicate()\nprint(out)",
        "for name in CaseInsensitiveDict(headers):\n    print(name)",
        "for name, value in CaseInsensitiveDict(headers).items():\n    print(name)",
        "print(CaseInsensitiveDict(headers)['X-Trace'])",
        "print(Connection('db', token))",
        "print(Connection('db', token).headers, Connection('db', token).kind)",
        "print(Connection('db', token).user, Connection('db', token).host)",
        "print(Connection('db', token).where(a=1), Connection('db', token).label)",
        "print(Connection('db', token).rows)",
        "print(Replica(token), Replica(token).lag, Replica(token).host)",
        "print(Replica(token).where(), Replica(token).label, Replica(token).headers)",
        "print(Cache('db', token).opened_with())",
    ],
)
def test_answers_are_not_reported(body):
    assert not _reports(body)
