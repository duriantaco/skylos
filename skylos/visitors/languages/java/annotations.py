"""Java and Kotlin annotations that do *not* mean something else runs the code.

A test runner, a container or a code generator finds ``@Test``, ``@Provides`` or
``@Subscribe`` methods by their annotation. Every framework brings its own, so
an annotation counts as such a caller unless it is known to only describe or
wrap the declaration.
"""

from __future__ import annotations

INERT_ANNOTATIONS = frozenset(
    # ``.fxml`` files name the ``@FXML`` methods they run; those are read directly.
    """
    FXML
    API Async Beta Cacheable CacheEvict CachePut CanIgnoreReturnValue CheckForNull
    CheckReturnValue Contract Counted Deprecated Documented Experimental
    FunctionalInterface Generated GuardedBy Immutable Incubating Inherited Internal
    InlineMe IntRange JvmField JvmInline JvmName JvmOverloads JvmRecord
    JvmSuppressWildcards JvmWildcard Language Locked Loggable Metered MustBeClosed Native NonNull
    NonNullApi Nonnull NotNull NotThreadSafe NullMarked NullUnmarked Nullable OptIn Override
    ParametersAreNonnullByDefault Parcelize PermitAll PreAuthorize PublishedApi Pure
    Repeatable ReplaceWith RequiresApi RequiresOptIn
    Retention Retryable RolesAllowed SafeVarargs Secured SneakyThrows Suppress
    SuppressFBWarnings SuppressLint SuppressWarnings Synchronized Target TargetApi
    ThreadSafe Throws Timed Traced Transactional Transient UiThread Unstable UnstableApi
    VisibleForTesting Volatile WorkerThread
    """.split()
)
# Lombok and serializers add code to a class that something else has to use.
_DATA_CLASS_ANNOTATIONS = frozenset(
    """
    AllArgsConstructor Accessors Builder CommonsLog CustomLog Data EqualsAndHashCode
    FieldDefaults Getter JsonAutoDetect JsonDeserialize JsonFormat JsonIgnoreProperties
    JsonInclude JsonNaming JsonPropertyOrder JsonRootName JsonSerialize JsonSubTypes
    JsonTypeInfo JsonTypeName Log Log4j Log4j2 NoArgsConstructor RequiredArgsConstructor
    Setter Slf4j SuperBuilder ToString UtilityClass Value With XmlAccessorType XmlType
    """.split()
)
INERT_CLASS_ANNOTATIONS = INERT_ANNOTATIONS | _DATA_CLASS_ANNOTATIONS
# The serializer calls these on objects that other code has to create or ask for.
_DATA_MEMBER_ANNOTATIONS = frozenset(
    """
    Column Id JsonAlias JsonAnyGetter JsonAnySetter JsonCreator JsonGetter JsonIgnore
    JsonProperty JsonSetter JsonValue SerializedName XmlAttribute XmlElement
    XmlTransient
    """.split()
)
INERT_FOR_OWNER = INERT_ANNOTATIONS | _DATA_MEMBER_ANNOTATIONS
# A container creates these objects and never stores or sends their fields.
BEAN_ANNOTATIONS = frozenset(
    """
    Aspect Component Configuration Controller ControllerAdvice Repository
    RestController RestControllerAdvice Service SpringBootApplication
    """.split()
)
# Annotations that may stand next to those and do not read fields either.
FIELDLESS_ANNOTATIONS = BEAN_ANNOTATIONS | frozenset(
    """
    CommonsLog CrossOrigin Deprecated DependsOn EnableAsync EnableAspectJAutoProxy
    EnableCaching EnableScheduling EnableTransactionManagement EnableWebMvc
    EnableWebSecurity Lazy Log Log4j Log4j2 Order Primary Profile PropertySource
    RequestMapping Scope Slf4j SuppressWarnings Transactional Validated
    """.split()
)
