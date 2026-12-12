"""D251 and objects built from a credential: their answers are not the credential."""

import ast
import textwrap

import pytest

from skylos.rules.danger.danger_logging import scan

HEADER = '''
import logging, os
import boto3, requests
from dataclasses import dataclass
from github import Github
from openai import OpenAI
from pydantic import SecretStr
from app import Client, Settings, wrap

log = logging.getLogger(__name__)

class Api:
    def __init__(self, token, repo):
        self.token = token
        self.repo = repo
        self.headers = {"Authorization": f"token {token}"}

    def issues(self):
        reply = requests.get(self.repo, headers=self.headers)
        found = []
        for item in reply.json():
            found.append(item["title"])
        return found

    def count(self):
        return len(self.issues())

    def sent_headers(self):
        return self.headers

    def value(self):
        return self.token

    def nested(self):
        return self.value()

    @property
    def name(self):
        return self.repo

    @property
    def login(self):
        return self.token

@dataclass
class Login:
    user: str
    password: str

def main():
    token = os.environ["API_TOKEN"]
'''


def lines_reported(body):
    source = HEADER + textwrap.indent(textwrap.dedent(body), "    ")
    return bool(scan(ast.parse(source), {"filename": "app.py"}))


@pytest.mark.parametrize(
    "body",
    [
        "c = OpenAI(api_key=token)\n"
        "r = c.chat.completions.create(model='x')\n"
        "print(r.choices[0].message.content)",
        "for repo in Github(token).get_user().get_repos():\n    print(repo.name)",
        "s = boto3.client('s3', aws_secret_access_key=token)\n"
        "print(s.list_buckets()['Buckets'])",
        "for title in Api(token, 'r').issues():\n    print(title)",
        "print(Api(token, 'r').count())",
        "with Api(token, 'r') as c:\n    log.info('found %s', c.issues())",
        "print(Api(token, 'r').repo)",
        "print(Api(token, 'r').name)",
        "print(Api(token, 'r'))",
        "print(Client(token=token).ping())",
        "print(Client(token=token).base_url)",
        "print(Login('me', token).user)",
        "print(SecretStr(token))",
    ],
)
def test_answers_of_an_authenticated_object_are_not_reported(body):
    assert not lines_reported(body)


@pytest.mark.parametrize(
    "body",
    [
        "print(Api(token, 'r').token)",
        "print(Api(token, 'r').headers)",
        "print(Api(token, 'r').value())",
        "print(Api(token, 'r').nested())",
        "print(Api(token, 'r').sent_headers())",
        "print(Api(token, 'r').login)",
        "print(vars(Api(token, 'r')))",
        "print(Api(token, 'r').__dict__)",
        "print(Login('me', token))",
        "print(Login('me', token).password)",
        "print(OpenAI(api_key=token).api_key)",
        "print(Settings(token=token))",
        "print(Settings(token=token).model_dump())",
        "print(SecretStr(token).get_secret_value())",
        "print(wrap(token))",
        "print(wrap(token).strip())",
        "print(token.split('-')[0:9])",
        "print([token].copy())",
        "print({'t': token}.items())",
    ],
)
def test_the_credential_itself_is_still_reported(body):
    assert lines_reported(body)
