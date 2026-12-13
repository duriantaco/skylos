"""What PHP inheritance keeps alive across files.

``static::LIMIT`` and ``$this->limit`` in a parent read the redeclared member of
the child the object was built from. A class that extends or implements a type
the project does not contain belongs to the framework or tool that supplies the
type, which can find such classes by folder, name or interface.
"""

from __future__ import annotations

from collections import defaultdict

OVERRIDE_PREFIX = "~override."

# Types every PHP build supplies. They never look for the classes that use them.
_BUILTIN_TYPES = frozenset(
    """
    allowdynamicproperties appenditerator argumentcounterror arithmeticerror
    arrayaccess arrayiterator arrayobject assertionerror attribute backedenum
    badfunctioncallexception badmethodcallexception cachingiterator
    callbackfilteriterator closure countable dateinterval dateperiod datetime
    datetimeimmutable datetimeinterface datetimezone directoryiterator
    divisionbyzeroerror domainexception domdocument domelement domnode emptyiterator
    error errorexception exception filesystemiterator filteriterator generator
    globiterator infiniteiterator invalidargumentexception iterator iteratoraggregate
    iteratoriterator jsonexception jsonserializable lengthexception limititerator
    logicexception multipleiterator mysqli norewinditerator outeriterator
    outofboundsexception outofrangeexception overflowexception parentiterator pdo
    pdoexception pdostatement php_user_filter rangeexception recursivearrayiterator
    recursivecachingiterator recursivecallbackfilteriterator recursivedirectoryiterator
    recursivefilteriterator recursiveiterator recursiveiteratoriterator
    recursiveregexiterator recursivetreeiterator reflectionclass reflectionexception
    reflectionmethod reflector regexiterator runtimeexception seekableiterator
    serializable sessionhandler sessionhandlerinterface simplexmlelement soapclient
    soapfault soapserver splbool spldoublylinkedlist splenum splfileinfo splfileobject
    splfixedarray splfloat splheap splint splmaxheap splminheap splobjectstorage
    splobserver splpriorityqueue splqueue splstack splstring splsubject
    spltempfileobject stdclass stringable throwable traversable typeerror
    underflowexception unexpectedvalueexception unhandledmatcherror unitenum valueerror
    weakmap weakreference ziparchive
    """.split()
)


class PhpInheritance:
    """Class relations between PHP definitions, by case-insensitive name."""

    def __init__(self, definitions):
        self._children = defaultdict(set)
        self._classes = {}
        self._members = defaultdict(list)
        for definition in definitions:
            name = definition.name.casefold()
            if definition.type == "class":
                self._classes[name] = definition
                for base in definition.base_classes or ():
                    self._children[base.casefold()].add(name)
            elif definition.type == "variable":
                self._members[name].append(definition)

    def overrides(self, member: str) -> list:
        """Redeclarations of ``Owner.member`` in the classes below the owner."""
        owner, _, name = member.casefold().rpartition(".")
        found, seen, pending = [], {owner}, [owner]
        while pending:
            for child in self._children.get(pending.pop(), ()):
                if child not in seen:
                    seen.add(child)
                    pending.append(child)
                    found += self._members.get(f"{child}.{name}", ())
        return found

    def supplied_elsewhere(self, is_modelled) -> list:
        """Classes that build on a type the project does not contain.

        ``is_modelled(file, base)`` tells which suppliers have their own rules.
        Nobody can build an abstract class, so only its children keep it.
        """
        return [
            definition
            for definition in self._classes.values()
            if not getattr(definition, "php_abstract", False)
            and any(
                base.casefold() not in self._classes
                and base.rpartition(".")[2].casefold() not in _BUILTIN_TYPES
                and not is_modelled(definition.filename, base)
                for base in self._lineage(definition)
            )
        ]

    def _lineage(self, definition) -> set[str]:
        bases, pending = set(), list(definition.base_classes or ())
        while pending:
            base = pending.pop()
            if base in bases:
                continue
            bases.add(base)
            parent = self._classes.get(base.casefold())
            if parent is not None:
                pending.extend(parent.base_classes or ())
        return bases
