"""Tell whether computing the first value of a field can do anything else.

``private static final Plugin P = Plugins.register();`` has to stay even when
nothing reads ``P``.
"""

from __future__ import annotations

# A bound method reference evaluates its receiver now, as in register()::run.
_DEFERRED = frozenset({"lambda_expression", "class_literal"})
_EFFECTS = frozenset(
    {
        "assignment_expression",
        "explicit_constructor_invocation",
        "method_invocation",
        "object_creation_expression",
        "update_expression",
    }
)
_PLAIN_OBJECTS = frozenset(
    """
    ArrayBlockingQueue ArrayDeque ArrayList AtomicBoolean AtomicInteger AtomicLong
    AtomicReference BigDecimal BigInteger ConcurrentHashMap ConcurrentLinkedQueue
    CopyOnWriteArrayList CountDownLatch Date DecimalFormat EnumMap HashMap HashSet
    LinkedBlockingQueue LinkedHashMap LinkedHashSet LinkedList Object PriorityQueue
    Random ReentrantLock ReentrantReadWriteLock Semaphore SimpleDateFormat String
    StringBuffer StringBuilder ThreadLocal TreeMap TreeSet
    """.split()
)
_PLAIN_CALLS = frozenset(
    {
        ("Arrays", "asList"),
        ("Collections", "emptyList"),
        ("Collections", "emptyMap"),
        ("Collections", "emptySet"),
        ("DateTimeFormatter", "ofPattern"),
        ("Duration", "ofMillis"),
        ("Duration", "ofMinutes"),
        ("Duration", "ofSeconds"),
        ("List", "of"),
        ("LogFactory", "getLog"),
        ("LogManager", "getLogger"),
        ("Logger", "getLogger"),
        ("LoggerFactory", "getLogger"),
        ("Map", "of"),
        ("Pattern", "compile"),
        ("Set", "of"),
        ("System", "currentTimeMillis"),
        ("System", "nanoTime"),
    }
)
_BOXES = frozenset({"Boolean", "Byte", "Double", "Integer", "Long", "Short", "String"})


def has_no_effect(value, text) -> bool:
    """Whether ``value``, an initializer or ``None``, only computes a value."""
    pending = [value] if value is not None else []
    while pending:
        node = pending.pop()
        if node.type in _DEFERRED:
            continue
        if node.type in _EFFECTS and not _is_plain(node, text):
            return False
        pending.extend(node.named_children)
    return True


def _is_plain(node, text) -> bool:
    if node.type == "object_creation_expression":
        created = node.child_by_field_name("type")
        if created.type == "generic_type":
            created = created.named_children[0]
        has_body = any(child.type == "class_body" for child in node.children)
        return not has_body and text(created) in _PLAIN_OBJECTS
    if node.type != "method_invocation":
        return False
    owner = node.child_by_field_name("object")
    if owner is None:
        return False
    call = text(owner), text(node.child_by_field_name("name"))
    return call in _PLAIN_CALLS or (call[0] in _BOXES and call[1] == "valueOf")
