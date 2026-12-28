"""Static inputs adapted from the three examples in Skylos issue 1440."""

import argparse
import os


def component(text):
    if not text or text in (".", "..") or "/" in text or "\x00" in text:
        raise ValueError
    return text


def read_checked(directory, name):
    name = component(name)
    return os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)


def read_unchecked(directory, name):
    return os.open(name, os.O_RDONLY, dir_fd=directory)


def run(directory):
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", required=True)
    options = parser.parse_args()
    read_checked(directory, options.name)
    read_unchecked(directory, options.name)
    return os.open(options.name, os.O_RDONLY)
