def prepare(): return 1
def orphan(): return 2
def on_ready(): return 0
def on_ready():  # skylos: ignore loaded by the plugin host
    return prepare()
def retired():  # skylos: ignore kept for compatibility
    return orphan()
