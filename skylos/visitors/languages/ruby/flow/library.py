"""Library methods where request data becomes code, SQL or an address."""

from __future__ import annotations

# Prefixes of ``Value.kind``; the name of the class follows.
LIBRARY = "library:"
CLASS = "class:"
INSTANCE = "instance:"
RECORD_SET = "relation:"

KERNEL_COMMANDS = frozenset({"exec", "spawn", "system"})
COMMAND_LIBRARIES = {
    "Kernel": KERNEL_COMMANDS,
    "Process": frozenset({"exec", "spawn"}),
    "Open3": frozenset(
        {"capture2", "capture2e", "capture3", "popen2", "popen2e", "popen3"}
    ),
    "IO": frozenset({"popen"}),
    "PTY": frozenset({"getpty", "spawn"}),
}
_VERBS = frozenset({"delete", "get", "head", "options", "patch", "post", "put"})
URL_LIBRARIES = {
    "Net.HTTP": frozenset(
        {"get", "get_print", "get_response", "new", "post", "post_form", "start"}
    ),
    "URI": frozenset({"open"}),
    "OpenURI": frozenset({"open_uri"}),
    "Excon": _VERBS,
    "Faraday": _VERBS,
    "HTTP": _VERBS,
    "HTTParty": _VERBS,
    "HTTPX": _VERBS,
    "RestClient": _VERBS,
    "Typhoeus": _VERBS,
}
CONNECTIONS = {
    ("SQLite3.Database", "new"): "sqlite",
    ("SQLite3.Database", "open"): "sqlite",
    ("PG", "connect"): "postgres",
    ("PG.Connection", "new"): "postgres",
    ("PG.Connection", "open"): "postgres",
    ("Mysql2.Client", "new"): "mysql",
    ("Sequel", "connect"): "dataset",
    ("Sequel", "sqlite"): "dataset",
    ("Sequel", "postgres"): "dataset",
    ("Sequel", "mysql2"): "dataset",
}
QUERY_METHODS = {
    "connection": frozenset(
        """delete exec_delete exec_insert exec_query exec_update execute insert query
        select_all select_one select_rows select_value select_values update""".split()
    ),
    "sqlite": frozenset(
        """execute execute2 execute_batch execute_batch2 get_first_row get_first_value
        prepare query""".split()
    ),
    "postgres": frozenset(
        "async_exec async_query exec exec_params query send_query".split()
    ),
    "mysql": frozenset({"prepare", "query"}),
    "dataset": frozenset(
        "execute execute_ddl execute_dui fetch run with_sql".split()
    ),
}
RECORD_CONNECTIONS = frozenset(
    {"connection", "lease_connection", "retrieve_connection"}
)
# Active Record runs a string given to these as SQL. ``order`` and ``pluck``
# refuse anything that is not a column name.
SQL_METHODS = frozenset(
    """average calculate count count_by_sql delete_by destroy_by find_by find_by!
    find_by_sql from group having joins left_outer_joins lock maximum minimum not
    reselect select sum update_all where""".split()
)
SQL_LITERALS = frozenset({("Arel", "sql"), ("Sequel", "lit"), ("Arel.Nodes.SqlLiteral", "new")})
RELATIONS = frozenset(
    """all annotate distinct eager_load except extending find_each from group having
    in_batches includes joins left_joins left_outer_joins limit lock merge none not
    offset only or order preload readonly references reorder reselect reverse_order
    rewhere select strict_loading unscope unscoped where with""".split()
)
RECORDS = frozenset(
    """build create create! create_or_find_by find find_by find_by! find_or_create_by
    find_or_initialize_by first first! first_or_create first_or_initialize last last!
    new take take!""".split()
)
DECODERS = frozenset(
    {
        ("Base64", "decode64"),
        ("Base64", "strict_decode64"),
        ("Base64", "urlsafe_decode64"),
        ("CGI", "unescape"),
        ("JSON", "load"),
        ("JSON", "parse"),
        ("JSON", "parse!"),
        ("URI", "decode_www_form"),
        ("URI", "decode_www_form_component"),
        ("Zlib", "gunzip"),
        ("Zlib.Inflate", "inflate"),
    }
)
ADDRESSES = frozenset({("Addressable.URI", "parse"), ("URI", "join"), ("URI", "parse")})
YAML_LIBRARIES = frozenset({"Psych", "YAML"})
OBJECT_LOADERS = frozenset({("Marshal", "load"), ("Marshal", "restore")})
CLASS_LOOKUPS = frozenset({"constantize", "safe_constantize"})
SHELLS = frozenset(
    """sh bash dash zsh ksh /bin/sh /bin/bash /usr/bin/sh /usr/bin/bash""".split()
)
SHELL_FLAGS = frozenset({"-c", "-ic", "-lc"})
