"""Framework names whose behaviour the value model knows."""

# Framework types whose behaviour the value model relies on. A project type of
# the same name is resolved first and gets none of these meanings.
FRAMEWORK_TYPES = {
    name.rsplit(".", 1)[-1]: name
    for name in (
        "System.AppContext",
        "System.Boolean",
        "System.Byte",
        "System.Convert",
        "System.DateOnly",
        "System.DateTime",
        "System.DateTimeOffset",
        "System.Decimal",
        "System.Double",
        "System.Enum",
        "System.Guid",
        "System.Int16",
        "System.Int32",
        "System.Int64",
        "System.Math",
        "System.SByte",
        "System.Single",
        "System.String",
        "System.StringComparer",
        "System.StringComparison",
        "System.TimeOnly",
        "System.TimeSpan",
        "System.UInt16",
        "System.UInt32",
        "System.UInt64",
        "System.Version",
        "System.Collections.Concurrent.ConcurrentDictionary",
        "System.Collections.Generic.Dictionary",
        "System.Collections.Generic.HashSet",
        "System.Collections.Generic.ICollection",
        "System.Collections.Generic.IDictionary",
        "System.Collections.Generic.IEnumerable",
        "System.Collections.Generic.IList",
        "System.Collections.Generic.IReadOnlyCollection",
        "System.Collections.Generic.IReadOnlyDictionary",
        "System.Collections.Generic.IReadOnlyList",
        "System.Collections.Generic.IReadOnlySet",
        "System.Collections.Generic.ISet",
        "System.Collections.Generic.List",
        "System.Collections.Frozen.FrozenDictionary",
        "System.Collections.Frozen.FrozenSet",
        "System.Collections.Immutable.IImmutableSet",
        "System.Collections.Immutable.ImmutableArray",
        "System.Collections.Immutable.ImmutableDictionary",
        "System.Collections.Immutable.ImmutableHashSet",
        "System.Collections.Immutable.ImmutableList",
        "System.Globalization.CultureInfo",
        "System.IO.Directory",
        "System.IO.DirectoryInfo",
        "System.IO.FileInfo",
        "System.IO.Path",
    )
}
# Their text is digits, hex digits, separators or a fixed word.
PLAIN_VALUE_TYPES = frozenset(
    FRAMEWORK_TYPES[name]
    for name in (
        "Boolean",
        "Byte",
        "DateOnly",
        "DateTime",
        "DateTimeOffset",
        "Decimal",
        "Double",
        "Guid",
        "Int16",
        "Int32",
        "Int64",
        "Math",
        "SByte",
        "Single",
        "TimeOnly",
        "TimeSpan",
        "UInt16",
        "UInt32",
        "UInt64",
        "Version",
    )
)
CONSTANT_OPTION_TYPES = frozenset(
    FRAMEWORK_TYPES[name]
    for name in ("CultureInfo", "StringComparer", "StringComparison")
)
SEQUENCE_TYPES = frozenset(
    FRAMEWORK_TYPES[name]
    for name in (
        "HashSet",
        "ICollection",
        "IEnumerable",
        "IList",
        "IReadOnlyCollection",
        "IReadOnlyList",
        "IReadOnlySet",
        "ISet",
        "ImmutableArray",
        "ImmutableHashSet",
        "ImmutableList",
        "List",
    )
)
MAP_TYPES = frozenset(
    FRAMEWORK_TYPES[name]
    for name in (
        "ConcurrentDictionary",
        "Dictionary",
        "IDictionary",
        "IReadOnlyDictionary",
        "ImmutableDictionary",
    )
)
READ_ONLY_COLLECTION_TYPES = frozenset(
    FRAMEWORK_TYPES[name]
    for name in (
        "FrozenDictionary",
        "FrozenSet",
        "IEnumerable",
        "IImmutableSet",
        "IReadOnlyCollection",
        "IReadOnlyDictionary",
        "IReadOnlyList",
        "IReadOnlySet",
        "ImmutableArray",
        "ImmutableDictionary",
        "ImmutableHashSet",
        "ImmutableList",
    )
)
NUMBER_CONVERSIONS = frozenset(
    {
        "ToBoolean",
        "ToByte",
        "ToDateTime",
        "ToDecimal",
        "ToDouble",
        "ToInt16",
        "ToInt32",
        "ToInt64",
        "ToSByte",
        "ToSingle",
        "ToUInt16",
        "ToUInt32",
        "ToUInt64",
    }
)
DIRECTORY_LISTING_METHODS = frozenset(
    {
        "EnumerateDirectories",
        "EnumerateFileSystemEntries",
        "EnumerateFileSystemInfos",
        "EnumerateFiles",
        "GetDirectories",
        "GetFileSystemEntries",
        "GetFileSystemInfos",
        "GetFiles",
    }
)
ELEMENT_METHODS = frozenset(
    {
        "Find",
        "First",
        "FirstOrDefault",
        "Last",
        "LastOrDefault",
        "Single",
        "SingleOrDefault",
    }
)
SAME_ELEMENTS_METHODS = frozenset(
    {
        "AsEnumerable",
        "AsReadOnly",
        "Distinct",
        "OrderBy",
        "OrderByDescending",
        "Reverse",
        "Skip",
        "Take",
        "ThenBy",
        "ThenByDescending",
        "ToArray",
        "ToFrozenDictionary",
        "ToFrozenSet",
        "ToHashSet",
        "ToImmutableArray",
        "ToImmutableHashSet",
        "ToImmutableList",
        "ToList",
        "Where",
    }
)
LETTER_CASE_METHODS = frozenset(
    {"ToLower", "ToLowerInvariant", "ToUpper", "ToUpperInvariant"}
)
# On fixed text with fixed arguments these return text the program chose.
TEXT_METHODS = LETTER_CASE_METHODS | {
    "GetValueOrDefault",
    "Insert",
    "PadLeft",
    "PadRight",
    "Remove",
    "Replace",
    "Substring",
    "ToString",
    "Trim",
    "TrimEnd",
    "TrimStart",
}
# Calling these on an object leaves the object as it was; a list has an
# ``Insert`` and a ``Remove`` too, and those change it.
READ_METHODS = (
    (TEXT_METHODS - {"Insert", "Remove"})
    | ELEMENT_METHODS
    | SAME_ELEMENTS_METHODS
    | DIRECTORY_LISTING_METHODS
    | {
        "All",
        "Any",
        "CompareTo",
        "ConfigureAwait",
        "Contains",
        "ContainsKey",
        "ContainsValue",
        "Count",
        "ElementAt",
        "EndsWith",
        "Equals",
        "Exists",
        "FindIndex",
        "GetHashCode",
        "GetType",
        "IndexOf",
        "IndexOfAny",
        "Max",
        "Min",
        "Select",
        "Split",
        "StartsWith",
        "TryGetValue",
    }
)
# These turn numbers into text of the sender's choice.
CHARACTER_METHODS = frozenset({"ConvertFromUtf32", "GetChars", "GetString", "ToChar"})
APP_ROOT_MEMBERS = frozenset({"BaseDirectory", "ContentRootPath", "CurrentDirectory"})
