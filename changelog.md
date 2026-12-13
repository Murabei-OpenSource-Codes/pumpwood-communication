# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [2.4.68] - 2026-12-13

### Added
- **`tests/test_batch_base_filter_skip`**: unit tests for
  ``base_filter_skip`` on batch ``aggregate``/``pivot`` paths and
  ``parallel_pivot``.

### Changed
- **`parallel_pivot`**: forward ``limit`` to ``pivot``.
- **`LIST_CHUNK_SIZE`**: read only ``PUMPWOOD_COMMUNICATION__LIST_CHUNK_SIZE``
  (no legacy typo fallback).

## [2.4.66] - 2026-12-04

### Added
- **`pivot_by_chunks`**: chunked ``pivot`` with ``id__gt`` cursor;
  client-side ``order_by`` on the merged ``DataFrame`` (PumpWood
  ``'col'`` / ``'-col'`` tokens); optional ``limit`` (not combinable with
  non-empty ``order_by``).
- **Chunk env defaults**: ``LIST_CHUNK_SIZE`` and ``PIVOT_CHUNK_SIZE`` in
  ``config.py``, driven by ``PUMPWOOD_COMMUNICATION__LIST_CHUNK_SIZE`` and
  ``PUMPWOOD_COMMUNICATION__PIVOT_CHUNK_SIZE``.

### Changed
- **`list_by_chunks`**: when ``chunk_size`` is omitted, uses
  ``LIST_CHUNK_SIZE`` (default 1000) instead of a hard-coded 10000.
- **Batch and parallel pivot**: ``base_filter_skip`` on ``aggregate``,
  ``pivot``, ``pivot_by_chunks``, ``flat_list_by_chunks``,
  ``get_pks_from_unique_field``, and ``parallel_pivot`` (query parameters
  on pivot/aggregate POST, same as ``list``).

## [2.4.65] - 2026-11-18

### Added
- **`create_hash_from_file`**: SHA-1 digest of file content read in chunks;
  optional ``salt`` and ``HASH_SALT`` via ``get_env`` (same pattern as
  ``create_hash_from_str`` and ``create_hash_from_dict``).

## [2.4.64] - 2026-11-16

### Changed
- **Dependencies**: restrict ``SQLAlchemy`` to ``>=1.3.19,<2.1`` in
  ``pyproject.toml`` and ``pyproject_template.toml``.

## [2.4.63] - 2026-11-10
### Added
- **`parallel_call`**: optional ``error_handler`` and ``filter_errors``.
  Handlers receive ``index``, ``args``, and ``error``; ``return None``
  records ``ParallelErrorSentinel`` and continues; ``return`` an
  ``Exception`` to abort with the same normalization as an unhandled
  worker failure; raising from the handler also aborts.
- **`ParallelErrorSentinel`** and **`ParallelTaskErrorHandler`** (wraps
  and validates ``index`` / ``args`` / ``error``) exported from
  ``pumpwood_communication.microservice_abc.parallel``.
- **`ParallelErrorHandlerInput`** type alias and
  **`coerce_parallel_task_error_handler`** for bare callables on
  ``parallel_call`` and ``parallel_*`` helpers.
- **Handler validation**: ``PumpWoodWrongParameters`` when a parallel
  ``error_handler`` lacks ``index``, ``args``, and ``error``;
  ``PumpWoodNotImplementedError`` when the handler returns a value other
  than ``None`` or an ``Exception``.
- **Parallel helpers**: ``error_handler`` and ``filter_errors`` forwarded
  on all ``parallel_*`` methods that call ``parallel_call``.
- **`filter_errors=False`**: ``parallel_call`` returns
  ``{"result": [...], "errors": [ParallelErrorSentinel, ...]}``;
  ``partition_parallel_results`` and ``finalize_parallel_output`` for
  list/pivot flattening.

## [2.4.61] - 2026-10-08

### Fixed
- **`pivot`**: POST payload key ``variables`` now sends the resolved
  ``fields`` value (including fallback from deprecated ``variables``)
  instead of the raw ``variables`` argument alone.

## [2.4.60] - 2026-10-07

### Added
- **`ABCETLMicroservice`**: mixin exported from
  ``pumpwood_communication.microservice_abc.system``.
- **`PumpWoodMicroService.trigger_etl_process`**: call
  ``ETLTrigger.process_matching_triggers``; returns ``None`` when
  ``pumpwood-etl-app`` is not registered at Kong.

### Changed
- **`trigger_etl_process`**: Google docstring and ``bool | None`` return
  annotation aligned with Kong skip behavior.

### Fixed
- **`parallel_execute_action`**: include ``pk`` in parallel column
  arguments passed to ``execute_action``.

## [2.4.58] - 2026-10-05

### Added
- **ETL result types**: ``ETLResultObjectSave``, ``ETLResultObjectDelete``,
  ``ETLResultActionRun``, and ``ETLResultAuxInfo`` exported from
  ``pumpwood_communication.type`` (subclasses of ``ETLAuxResults``).

### Changed
- **`ETLAuxResults`**: marker base class for typed ETL outcomes; no
  shared ``result_key`` / ``data`` fields (use result subclasses).
- **ETL optional fields**: ``ETLDimensions`` and ``ETLDataInputObject``
  optional lists annotated as ``list[...] | None``.

## [2.4.57] - 2026-09-15

### Added
- **`CompositePkBase64Converter.load`**: accept a flat ``dict``; reject
  non-string keys with ``PumpWoodException``.

### Changed
- **`CompositePkBase64Converter.load`**: integer-like scalars (``int`` or
  numeric strings) return ``{"id": <int>}`` instead of a bare ``int``.
- **Error message**: non-integer float PK values use an updated message
  prefix.

## [2.4.56] - 2026-09-15

### Added
- **`list_by_chunks`**: ``foreign_key_fields`` argument; forwarded to each
  chunk ``list`` call (default ``False``).

### Changed
- **`list_by_chunks`**: default ``chunk_size`` is ``10000`` (was ``50000``).
- **`list_by_chunks`**: docstring describes primary-key cursor pagination
  via ``order_by=['id']`` and ``id__gt``.
- **`parallel_list_by_chunks`**: ``foreign_key_fields`` moved after
  ``chunk_size`` in the signature (keyword callers unchanged).

## [2.4.53] - 2026-09-09

### Added
- **`disable_etl_trigger`**: query parameter on ``save``, ``delete``,
  and ``execute_action`` (default ``False``).
- **Parallel endpoints**: ``parallel_save``, ``parallel_delete``, and
  ``parallel_execute_action`` accept ``disable_etl_trigger`` as ``bool``
  or per-request ``list[bool]``.

## [2.4.52] - 2026-09-09

### Added
- **`PumpWoodMicroServiceBase.clone`**: create an independent copy of a
  microservice instance with the same connection settings; optionally
  copy the logged-in session for safe use in background threads.
- **ETL types**: ``ETLDimensions``, ``ETLDataInputObject``, ``ETLFact``,
  and ``ETLAuxResults`` dataclasses exported from
  ``pumpwood_communication.type``.

### Changed
- **`_check_auth_header`**: type hint accepts ``dict | None`` for
  ``auth_header``.

## [2.4.49] - 2026-07-21

### Added
- **``delete`` / ``delete_many``**: ``force_delete`` query parameter on
  simple delete endpoints (default ``False``).

### Changed
- **``delete_many``**: raises ``NotImplementedError`` when
  ``force_delete=True`` until parallel and backend support is ready.

## [2.4.48] - 2026-07-13

### Added
- **``tag``**: translation context disambiguation on
  ``PumpWoodException`` and ``raise_pumpwood_exception``.
- **``i8n_object``**: optional i18n backend attached to
  ``PumpWoodException`` for deferred message translation.

### Changed
- **Exception translation**: ``format_message`` calls
  ``i8n_object.t()`` when ``was_translated`` is ``False``.
- **Serialization**: ``to_dict`` exposes ``was_translated`` and ``tag``
  instead of ``translate``.
- **``PumpWoodOtherException``**: ``format_message`` returns the raw
  message without formatting.
- **Microservice error handler**: rehydrates ``was_translated`` from
  remote exception payloads.

## [2.4.46] - 2026-07-08

### Fixed
- **``retrieve_streaming_file``**: serialize query parameters with
  ``_dump_query_parameters`` before the streaming GET request so
  ``base_filter_skip`` and other non-string values are encoded like
  the rest of the API.

## [2.4.45] - 2026-07-08

### Added
- **``PumpwoodCache.refresh_cache``**: rebuilds the underlying
  ``FanoutCache`` via ``_build_fanout_cache`` and returns ``True``.

## [2.4.44] - 2026-07-07
### Added
- **Bulk save field types**: ``BulkSaveDefaultField`` to declare a static
  default value for a column during bulk save. ``MixinBulkSaveField`` as
  shared base for bulk-save field dataclasses; exported from
  ``pumpwood_communication.type``.

### Changed
- **Bulk save auto-fill types**: ``BulkSaveMicroserviceAutoFillField`` and
  ``BulkSaveLocalAutoFillField`` now inherit from ``MixinBulkSaveField``.


## [2.4.41] - 2026-06-19
### Fixed
- **``PumpWoodOtherException``**: accept ``translate`` in ``__init__`` so
  the fallback path in ``raise_pumpwood_exception`` (unknown exception
  name) no longer raises ``TypeError``. The flag is stored for API
  parity with ``PumpWoodException``; other exceptions are never
  translated.

## [2.4.40] - 2026-06-19
### Changed
- **``base_filter_skip`` default**: centralized in
  ``_resolve_base_filter_skip``. When omitted, superusers receive
  ``['ALL']``; other users receive ``[]``. Applied to all simple and
  parallel endpoints that accept the parameter.
- **Logout**: ``logout`` and ``logout_all`` clear token, auth header, and
  cached user via ``_evict_auth_state``.

### Fixed
- **``is_superuser()``**: read ``self.__user`` directly instead of
  ``getattr(self, "__user")``, which failed due to Python name mangling
  and always returned ``False``.

## [2.4.39] - 2026-06-19

### Added
- Cache retry settings: ``PUMPWOOD_COMMUNICATION__CACHE_RETRY_ATTEMPTS``
  and ``PUMPWOOD_COMMUNICATION__CACHE_RETRY_DELAY``.

### Changed
- **Environment variables**: prefer ``PUMPWOOD_COMMUNICATION__*`` spelling.
  Legacy ``PUMPWOOD_COMUNICATION__*`` names remain supported as fallback
  via config ``_getenv``.
- **Exception serialization**: ``to_dict`` / ``raise_from_dict`` round-trip
  with ``type``, ``status_code``, ``translate``, and ``parallel``.
- **Error propagation**: ``error_handler`` rehydrates from
  ``message_not_fmt`` instead of the formatted message.
- **Encryption config**: ``PumpwoodCryptography`` reads
  ``CRYPTO_FERNET_KEY`` from centralized config.
- Docstrings updated across exceptions, config, parallel, and permission
  modules.

### Fixed
- **Cache SQLite lock errors**: thread-safe ``FanoutCache`` initialization
  and retry with backoff on read/write under parallel workers.
- ``PumpWoodOtherException`` fallback no longer raises ``TypeError`` on
  unknown exception names.
- ``exceptions_dict`` registry now includes ``PumpWoodJSONLoadError`` and
  ``PumpWoodCacheError``.
- Config syntax errors and ``n_parallel`` alias overwrite on
  ``PARALLEL_CHUNK_SIZE``.

## [2.4.38] - 2026-06-19

### Changed
- Version bump for exception handling and environment variable refactor
  included in the ``2.4.39`` release notes above.

## [2.4.33] - 2026-05-19

### Added
- No adds.

### Changed
- **Docstring Refactoring**: Updated and standardized `parallel_pivot`
  docstrings to follow Google Style guidelines with a strict 80-character
  maximum width limit.

### Fixed
- **Parallel Pivot Replication Bug**: Added `force_replicate=True` to the
  `columns` argument in `parallel_pivot` to prevent incorrect unpacking
  across parallel tasks when the number of columns matched the number of
  arguments.

## [2.4.32] - 2026-05-08
### Added
- No adds.

### Changed
- **Exception Handling Refactor**:
  - Standardized `PumpWoodException`, `PumpWoodOtherException`, and the
    `raise_pumpwood_exception` factory to follow Google Style docstrings.
  - Eliminated mutable default argument anti-patterns by replacing
    `payload: dict = {}` with `None` and internal initialization across
    the exception hierarchy.
  - Enhanced type hinting and documentation for exception parameters
    (`status_code`, `translate`, `parallel`).
- **Improved Exception Factory**: Refactored `raise_pumpwood_exception` to
  include robust validation, error logging via `loguru`, and a safe fallback
  to `PumpWoodOtherException` for unregistered exception names.

### Fixed
- Resolved potential state-leakage bugs caused by shared mutable dictionaries
  in exception constructors.
- Corrected typos and PEP-8 formatting issues within `exceptions.py`.


## [2.4.31] - 2026-05-06
### Added
- No adds.

### Changed

- Standardized `list_by_chunks` docstrings to Google Format for better
  readability and tool compatibility.
- Updated `list_by_chunks` return type hints to include `pd.DataFrame` and
  `List[dict]` using `Union`.
- Refactored `list_by_chunks` return logic to remove unreachable code and
  improve structure.
- Corrected typos in comments and documentation within `list.py`.
- Fixed the pagination on `list_by_chunks` when the id__gt was passed
  as argument on filter_dict parameter.

### Removed

- No removes.

## [2.4.30] - 2026-05-05

### Added

- No adds.

### Changed

- **Fixed `list_by_chunks` logic**: Improved the pagination mechanism to correctly handle base64 encoded primary keys. It now extracts the `id` from composite keys to ensure seamless fetching of data chunks.
- **Documentation Standardization**: Completed the migration to Google Style docstrings and added comprehensive type hints across `ABCSimpleListMicroservice`, `ABCSimpleBatchMicroservice`, and the base classes.
- **Enhanced Serializers**:
  - Updated `pumpJsonDump` to support the `indent` argument, allowing for human-readable JSON output.
  - Improved `CompositePkBase64Converter.dump` to return the raw value instead of a base64 string when a single-field primary key (e.g., `{"id": value}`) is used.
- **Deprecation**: Added a deprecation warning for the `variables` argument in the `pivot` method, encouraging the use of `fields` for consistency.

### Removed

- No removes.

## [2.4.29] - 2026-05-02

### Added

- No adds.

### Changed

- Set `use_disk_cache=True` as the default behavior in `fill_options` for optimized schema retrieval.
- Fixed a bug in `fill_options` where substituting the request's `auth_header` caused conflicts with the microservice login. Introduced a localized `temp_auth_header` specifically for securely generating the cache hash without side-effects.

### Removed

- No removes.

## [2.4.28] - 2026-05-02

### Added

- Implemented `use_disk_cache` parameter in `fill_options` alongside the `FillOptionsNoDataCacheHash` to optimize schema retrieval.
- Introduced `authorization` to the cache hash to ensure strict cross-tenant data isolation and prevent metadata leakage.

### Changed

- Fixed mutable default argument bug in `fill_validation` endpoint.
- Standardized docstrings across `ABCSimpleInfoMicroservice` to comply with the Google Style format.
- Resolved typo issues and improved overall PEP-8 compliance in the module.

### Removed

- No removes.

## [2.4.27] - 2026-04-30

### Added

- `use_app_cache` parameter to `retrieve`, `list_one`, and their parallel
  counterparts. This enables application-level caching for individual object
  retrieval.
- `upsert` parameter to `save` and `parallel_save` methods. This allows
  creating  objects when a primary key is provided but doesn't exist on the
  database.

### Changed

- Improved type hints across `retrieve.py`, `save.py`, and parallel
  implementation modules.
- Replicated `use_app_cache` and `upsert` arguments in `parallel_retrieve`, `parallel_list_one`, and `parallel_save` to maintain consistency across the API.
- Updated `PumpWoodException.to_dict()` with a more specific return type hint.

### Removed

- No removes.

## [2.4.25] - 2026-04-28

### Added

- New `validate_primary_key_dict` method in `CompositePkBase64Converter` to enforce
  data integrity on composite keys (ensures flat dictionaries with no nesting).
- Support for `numpy` numeric types and `decimal.Decimal` in the `retrieve` method
  type validation.

### Changed

- Refactored `retrieve()` method:
  - Automatically handles dictionary-based primary keys (composite or unique
    constraints) by serializing them to base64.
  - Improved robustness of type checking using `numbers.Number` and `np.number`.
  - Significantly enhanced docstrings with detailed implementation examples.
- Updated `dump_dict()` to use centralized validation logic and fixed a keyword
  argument mismatch (`primary_key_dict`).

### Fixed

- Corrected potential "ghost" variable issues by using `serialized_pk` during
  URL construction in the retrieval pipeline.

## [2.4.19] - 2026-04-16

### Added

- No adds.

### Changed

- Fixed the fields argument on pivot that was not working.

### Removed

- No removes

## [2.4.18] - 2026-04-16

### Added

- No adds.

### Changed

- Fixed the `CompositePkBase64Converter` to convert dictionary with only
  `{"id": value}` to return just the `value` without base64 conversion.

### Removed

- No removes

## [2.4.17] - 2026-03-30

### Added

- Add types for return of action parameters and information.

### Changed

- No changes.

### Removed

- No removes

## [2.4.15] - 2026-03-30

### Added

- Sentinel class for autofill fields.

### Changed

- No changes.

### Removed

- No removes

## [2.4.12] - 2026-03-25

### Added

- No adds.

### Changed

- Fix cripto object not correct error raise.

### Removed

- No removes

## [2.4.11] - 2026-03-24

### Added

- Add `as_dataframe` argument to list and pivot function to return
  results as dataframe and set the columns according to the fields
  if passed as argument.

### Changed

- No changes.

### Removed

- No removes

## [2.4.8] - 2026-03-17

### Added

- No adds.

### Changed

- Set `PUMPWOOD_COMUNICATION__PARALLEL_CHUNK_SIZE` enviroment variable
  to set the chunk size of parallel bulk save operations.

### Removed

- No removes

## [2.4.2] - 2026-03-07

### Added

- No adds.

### Changed

- Refactor parallel implementation to use threads.

### Removed

- No removes

## [2.3.5] - 2026-03-05

### Added

- No adds.

### Changed

- Pivot function breaking with new fill_options return, it was made compatible
  with both actual and legacy.

### Removed

- No removes

## [2.3.2] - 2026-02-17

### Added

- No adds.

### Changed

- Migrate some enviroment variables get to config to centralize.
- Add new types to cover Primary Keys, now and today defauls.

### Removed

- No removes

## [2.3.1] - 2026-02-17

### Added

- Add Pumpwood types to allow consistency between Flask, Django, etc...

### Changed

- Refactor part of the batch calls.

### Removed

- No removes

## [2.2.49] - 2026-02-06

### Added

- No adds.

### Changed

- Add storage path to cache, in deployments with more than one service
  doming it is possible that cache might colide between services. I might
  not be a problem, but is better be safe than sorry.

### Removed

- No removes

## [2.2.48] - 2026-02-04

### Added

- Add base skip filter in save endpoint.

### Changed

- No changes.

### Removed

- No removes

## [2.2.47] - 2026-01-14

### Added

- No Adds.

### Changed

- Fix stream upload.

### Removed

- No removes

## [2.2.40] - 2025-12-30

### Added

- Add `base_filter_skip` parameter for end-points, this will send a
  list at URL parameters that can be used by super user to skip application
  of base_filter.

### Changed

- Refactor system end-points calls.

### Removed

- No removes

## [2.2.39] - 2025-11-28

### Added

- Add clear cache and heath check for each server pointing to new
  service general API paths.

### Changed

- Refactor system end-points calls.

### Removed

- No removes

## [2.2.32] - 2025-10-31

### Added

- No adds.

### Changed

- Fix JSON Decimal object conversion.
- Remove default dictionary and list to avoid default update mess.

### Removed

- No removes

## [2.2.26] - 2025-09-23

### Added

- No adds.

### Changed

- Fix composite primary key creation.

### Removed

- No removes

## [2.2.25] - 2025-09-16

### Added

- Allow clear and evicting (using a tag dictionary) cache .

### Changed

- No changes.

### Removed

- No removes

## [2.2.23] - 2025-09-09

### Added

- No adds.

### Changed

- Refactor pivot to batch class.

### Removed

- No removes

## [2.2.19, 2.2.20] - 2025-09-09

### Added

- No adds.

### Changed

- Add numpy to orjson serialization.
- Fix cache `expire` argument that was not been used.

### Removed

- No removes

## [2.2.15] - 2025-09-09

### Added

- No adds.

### Changed

- Set cache to a specific location for all workers to use the same
  disk cache database.

### Removed

- No removes

## [2.2.14] - 2025-09-09

### Added

- Add disk cache for get requests.

### Changed

- Refactor codes.

### Removed

- No removes

## [2.2.11] - 2025-03-08

### Added

- Add exception for unique errors on database `PumpWoodUniqueDatabaseError`.

### Changed

- No changes.

### Removed

- No removes

## [2.2.9] - 2025-03-08

### Added

- No adds.

### Changed

- Update `CompositePkBase64Converter.dump` to be able to pass a dictionary to
  `obj` (it just worked with objects before).

### Removed

- No removes

## [2.2.8] - 2025-03-08

### Added

- Add `add_pk_column` parameter to `pivot` function in order to return primary
  key column on pivot.

### Changed

- Changed behavior of `CompositePkBase64Converter.dump` to accept
  dictionary and list at `primary_keys` argument. It now permits to
  pass map dictionary to create composite primary converting fields
  to other keys. This can be used at related fields when the target
  object has different names. List argument will keep same behavior
  of the past implementation, and string will return the field without
  converting to base64 dictionary.

## [2.2.7] - 2025-03-08

### Added

- No adds

### Changed

- Changed behavior of `CompositePkBase64Converter.dump` to accept
  dictionary and list at `primary_keys` argument. It now permits to
  pass map dictionary to create composite primary converting fields
  to other keys. This can be used at related fields when the target
  object has different names. List argument will keep same behavior
  of the past implementation, and string will return the field without
  converting to base64 dictionary.

### Removed

- No removes.

## [2.2.4] - 2025-03-08

### Added

- No adds

### Changed

- Change env variable for debug from `DEBUG` to `PUMPWOOD_COMUNICATION__DEBUG`
  to reduce collision with Django and Flask debug env variables.

### Removed

- No removes.

## [2.2.4] - 2025-02-22

### Added

- Add indent argument to `serializers.pumpJsonDump` to make human readable
  JSON.

### Changed

- No changes

### Removed

- No removes.

## [2.2.3] - 2025-02-11

### Added

- No adds.

### Changed

- No changes

### Removed

- Remove debug prints
