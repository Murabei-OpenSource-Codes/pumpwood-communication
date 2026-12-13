# PumpWood Communication

This package facilitates communication with PumpWood-pattern endpoints
and helps with authentication. It was developed by Murabei Data Science
and is under the BSD-3-Clause license.

<p align="center" width="60%">
  <img src="static_doc/sitelogo-horizontal.png" /> <br>

  <a href="https://en.wikipedia.org/wiki/Cecropia">
    Pumpwood is a native Brazilian tree
  </a> which has a symbiotic relation with ants (Murabei)
</p>

## Objective and motivation

Python client library for PumpWood-style REST backends: login, CRUD,
actions, batch and parallel calls (optional per-task failure handling
on ``parallel_*`` helpers), disk cache, and typed exceptions.

### Why this exists

PumpWood services share a common endpoint layout (`rest/<model>/…`).
This package centralizes HTTP calls, auth token handling, error
rehydration, parallel chunking, and optional partial-failure handling
on parallel batches so workers and scripts do not reimplement that
wiring.

### How it is used

Import `PumpWoodMicroService`, configure `server_url` and credentials,
call `login()`, then use list, save, retrieve, delete, and action
helpers from workers, ETL jobs, notebooks, or other Murabei services.

### Scope

Owns the HTTP client, serializers, cache, hash helpers
(``pumpwood_communication.hash``), exception mapping, and shared
dataclass types for ETL payloads and view configuration. Backend
business rules, models, and deploy live in PumpWood API services. See
the generated docs for the full method list.

## Documentation

Check the documentation page
[here](https://murabei-opensource-codes.github.io/pumpwood-communication/pumpwood_communication.html).

## Install

Requires Python 3.6 or newer (`requires-python` in `pyproject.toml`).

```bash
pip install pumpwood-communication
```

For local development, install from the repository root with Poetry or
pip in editable mode.

Run unit tests from the repository root:

```bash
PYTHONPATH=src python3 -m unittest tests.test_batch_base_filter_skip -v
```

## Quick start

The main class in the package is `PumpWoodMicroService`. It abstracts
all endpoint communication using helper methods. Set credentials when
initializing the object or afterward with `init`.

```python
from pumpwood_communication.microservices import PumpWoodMicroService

microservice = PumpWoodMicroService(
    server_url="http://0.0.0.0:8080/",
    username="pumpwood", password="pumpwood")
microservice.login()
```

Sometimes it is easier to create the object first and set credentials
later with `init`:

```python
from pumpwood_communication.microservices import PumpWoodMicroService

microservice = PumpWoodMicroService()

# After many validations or other functions
[...]

microservice.init(
    server_url="http://0.0.0.0:8080/",
    username="pumpwood", password="pumpwood")
microservice.login()
```

`PumpWoodMicroService` constructor and `init` accept these parameters:

- **name:** Microservice name for debug purposes only; does not affect
  usage.
- **server_url:** Server URL using the PumpWood pattern.
- **username:** Username for the connection.
- **password:** Password for the connection.
- **verify_ssl:** In some test environments the endpoint may use a
  self-assigned certificate.

## Basic definition

These concepts help understand the general structure of PumpWood-based
endpoints.

PumpWood endpoints are organized by `model_class`, the class exposed
through the PumpWood API. Every object has its own primary key,
returned as `pk` in JSON responses regardless of the database column
name (`pk` may map to `id` or `identification_id` in the DB).

Composite keys may appear as a base64-encoded JSON string in ``pk``.
Use ``CompositePkBase64Converter.load`` from
``pumpwood_communication.serializers`` to decode to a flat dictionary
with string keys.
Integer-like values normalize to ``{"id": <int>}``; you can pass an
already-decoded ``dict`` and non-string keys raise
``PumpWoodException``.

All endpoints for a given `model_class` follow
`rest/[model_class]/[endpoint]/[?pk]&[query parameters]`. Examples:

- [POST] `rest/user/list/`
- [POST] `rest/user/list-without-pag/`
- [POST] `rest/user/save/`
- [GET] `rest/user/retrieve/5/`
- [POST] `rest/company/save/`
- [POST] `rest/company/actions/duplicate/5/`
- [GET] `rest/company/actions/`

## Raise and error treatment

When a PumpWood exception is identified in the request response, the
microservice re-raises it using the same exception type. This helps
debugging and propagating errors across endpoints.

Exceptions defined in the package can be raised directly:

```python
from pumpwood_communication.exceptions import PumpWoodException

raise PumpWoodException(
  message="Error to be mapped using the APIs",
  payload={
      "payload": "payload-data"
  })
```

## Base query filters and superuser

Many endpoints accept ``base_filter_skip`` to skip backend base query
filters (row-level restrictions). When the argument is omitted:

- **Superusers** (after ``login``) default to ``['ALL']``.
- **Other users** default to ``[]`` (no filters skipped).

Superuser status comes from the ``user`` object returned at login and
stored on the microservice instance. Explicit values are always passed
through unchanged.

``logout`` and ``logout_all`` clear the cached user, token, and auth
header so ``is_superuser()`` and ``base_filter_skip`` defaults reset
correctly.

Batch helpers ``aggregate``, ``pivot``, ``pivot_by_chunks``,
``flat_list_by_chunks``, ``get_pks_from_unique_field``, and
``parallel_pivot`` accept the same argument and forward it on each
request.

## Cloning the microservice client

Use ``clone()`` on ``PumpWoodMicroService`` to build a second client with
the same ``server_url``, credentials, and timeout settings. When
``copy_session=True`` (default) and the instance is logged in, the clone
receives a copy of the auth header and user so background threads can
call the API without sharing mutable token state with the original
client.

```python
worker_ms = microservice.clone()
# use worker_ms in a thread or async worker
```

Pass ``copy_session=False`` to get a fresh client that must ``login()``
on its first request.

## ETL dataclass types

Shared ETL payloads live in ``pumpwood_communication.type``:

- ``ETLDimensions``, ``ETLDataInputObject``, ``ETLFact`` — dimension
  and fact data for loads.
- ``ETLAuxResults`` — base type for ETL job outcomes.
- ``ETLResultObjectSave``, ``ETLResultObjectDelete``,
  ``ETLResultActionRun``, ``ETLResultAuxInfo`` — typed results for
  save, delete, action runs, and auxiliary metadata.

``ETLResultObjectDelete.pk`` accepts an ``int``, composite ``str``, or
flat ``dict`` primary key (same shapes as composite PK handling
elsewhere in the client).

## Environment variables

Correct spelling is ``PUMPWOOD_COMMUNICATION__*``. Legacy typo spelling
``PUMPWOOD_COMUNICATION__*`` is still supported as fallback when the
correct name is not set.

### Parallel and requests

- **PUMPWOOD_COMMUNICATION__N_PARALLEL:** Number of parallel requests.
  Default ``4``.
- **PUMPWOOD_COMMUNICATION__PARALLEL_CHUNK_SIZE:** Chunk size for
  parallel bulk save. Default ``10000``.
- **PUMPWOOD_COMMUNICATION__DEFAULT_TIMEOUT:** Default HTTP request
  timeout in seconds. Default ``60``.
- **PUMPWOOD_COMMUNICATION__DEBUG:** Refresh token on each request when
  ``TRUE``. Default ``FALSE``.
- **PUMPWOOD_COMMUNICATION__VERIFY_SSL:** Validate server certificates
  when ``TRUE``. Default ``TRUE``.

### Chunked list and pivot

- **PUMPWOOD_COMMUNICATION__LIST_CHUNK_SIZE:** Rows per ``list`` call in
  ``list_by_chunks`` when ``chunk_size`` is omitted. Default ``1000``.
- **PUMPWOOD_COMMUNICATION__PIVOT_CHUNK_SIZE:** Rows per ``pivot`` call
  in ``pivot_by_chunks`` when ``chunk_size`` is omitted. Legacy typo
  ``PUMPWOOD_COMUNICATION__PIVOT_CHUNK_SIZE`` is supported. Default
  ``100000``.

### Cache

- **PUMPWOOD_COMMUNICATION__CACHE_ENABLE:** Enable disk cache. Default
  ``TRUE``.
- **PUMPWOOD_COMMUNICATION__CACHE_BASE_PATH:** Sub-path under
  ``/tmp/pumpwood_cache/``. Default empty string.
- **PUMPWOOD_COMMUNICATION__CACHE_LIMIT_MB:** Disk cache size limit in
  megabytes. Default ``250``.
- **PUMPWOOD_COMMUNICATION__CACHE_DEFAULT_EXPIRE:** Default cache entry
  TTL in seconds. Default ``60``.
- **PUMPWOOD_COMMUNICATION__CACHE_TRANSACTION_TIMEOUT:** SQLite
  transaction timeout in seconds. Default ``0.1``. Use ``5`` or higher
  under heavy parallel load.
- **PUMPWOOD_COMMUNICATION__CACHE_N_SHARDS:** Number of FanoutCache
  shards. Default ``8``.
- **PUMPWOOD_COMMUNICATION__CACHE_RETRY_ATTEMPTS:** Retries on SQLite
  lock contention. Default ``5``.
- **PUMPWOOD_COMMUNICATION__CACHE_RETRY_DELAY:** Base delay in seconds
  between cache retries. Default ``0.05``.
- **PUMPWOOD_COMMUNICATION__AUTHORIZATION_CACHE_TIMEOUT:** TTL for
  authorization and row-permission cache. Default ``60``.

### Encryption

- **PUMPWOOD_COMMUNICATION__CRYPTO_FERNET_KEY:** Fernet key for
  ``PumpwoodCryptography``. No default; encrypt/decrypt raise when unset.

### Hash

- **HASH_SALT:** Salt prefix for SHA-1 helpers
  (``create_hash_from_dict``, ``create_hash_from_str``,
  ``create_hash_from_file``) when ``get_env`` is ``True`` and ``salt`` is
  empty. No default.

## Basic usage

The sections below cover common operations. For the full API, see the
generated documentation.

### List and list without pagination

Both methods list objects using dictionaries passed as payload on a
POST request.

```python
from pumpwood_communication.microservices import PumpWoodMicroService

microservice = PumpWoodMicroService(
    server_url="http://0.0.0.0:8080/",
    username="pumpwood", password="pumpwood")
microservice.login()

list_results = microservice.list(
    model_class="Company",
    filter_dict={
      "name__icontains": "Acme",
    }, exclude_dict={
      "status__in": ["deprected", "inactive"],
    },
    order_by=["holding_name", "-name"]
)
```

Use `filter_dict` and `exclude_dict` to adjust the query. Order results
with a list of fields; names starting with `-` sort in descending order.

`list` paginates results according to the backend page size.
`list_without_pag` does not paginate and must be used with caution for
large result sets.

Use `list_by_chunks` to walk large tables without loading everything at
once. It calls `list` repeatedly with `order_by=['id']`, a per-chunk
`limit` (default chunk size from ``LIST_CHUNK_SIZE``, default ``1000``),
and an ``id__gt`` cursor from the last row. Custom `order_by` is not
supported. Optional ``limit``
caps the total rows returned. Set ``foreign_key_fields=True`` to embed
related objects like on ``list``. When ``pk`` is a composite string,
``CompositePkBase64Converter.load`` supplies the ``id`` used for the
cursor.

```python
rows = microservice.list_by_chunks(
    model_class="Company",
    filter_dict={"status": "active"},
    fields=["pk", "name", "id"],
    chunk_size=10000,
    limit=500000,
)
```

``parallel_list_by_chunks`` runs the same pattern for multiple filter
sets in parallel.

Manual pagination using received primary keys is also possible:

```python
microservice = PumpWoodMicroService(
    server_url="http://0.0.0.0:8080/",
    username="pumpwood", password="pumpwood")
microservice.login()

# Get the first page results using the filters and the order
pag_1 = microservice.list(
    model_class="Company",
    filter_dict={
      "name__icontains": "Acme",
    }, exclude_dict={
      "status__in": ["deprected", "inactive"],
    },
    order_by=["holding_name", "-name"]
)

# Get the list of the pks received
pag_1_pks = [obj["pk"] for obj in pag_1]

# Use in the next page query
pag_2 = microservice.list(
    model_class="Company",
    filter_dict={
      "name__icontains": "Acme",
    }, exclude_dict={
      "status__in": ["deprected", "inactive"],
      "pk__in": pag_1_pks
    },
    order_by=["holding_name", "-name"]
)
```

Restrict fields returned by the endpoint with the `fields` parameter.
When `fields` is `None`, default columns are returned.

Use `__` to access related fields and apply operators (similar to the
Django ORM). Some examples:

#### Time, date, and numeric

- **gt:** Greater than.
- **lt:** Less than.
- **gte:** Greater than or equal.
- **lte:** Less than or equal.

#### List of values

- **in:** Check if a value is present in a list.

#### Text field

- **contains:** Check if a value contains another.
- **icontains:** Case-insensitive contains.
- **unaccent_icontains:** Contains, case and accent insensitive.
- **startswith:** Starts with the given text.
- **istartswith:** Starts with, case insensitive.
- **unaccent_istartswith:** Starts with, case and accent insensitive.
- **endswith:** Ends with the given text.
- **iendswith:** Ends with, case insensitive.
- **unaccent_iendswith:** Ends with, case and accent insensitive.

#### Date and time fields

- **year:** Date is in the specified year.
- **month:** Date is in the specified month.
- **day:** Date is on the specified day.

#### JSON fields

Access JSON key/value pairs with the `->` operator.

```python
list_results = microservice.list(
    model_class="Company",
    filter_dict={
      "json_dimensions->dim1__icontains": "test_dimention",
    }, exclude_dict={
      "json_extra_info->parameter__in": [
        1, "1", None],
    },
    order_by=[
      "json_extra_info->company-cat", "-name"]
)
```

### Saving and updating objects

Use the `save` method with a dictionary that includes `model_class` to
select the endpoint.

If `pk` is present, the object is updated. `pk=None` creates a new row.

```python
# Creating a new object
microservice.save(obj_dict={
  "model_class": "Company",
  "name": "New Company",
  "json_extra_info": {
      "cat": "joe"
  },
  "json_dimensions": {
      "dim1": "test_save"
  }
})

# Updating an object in the database
microservice.save(obj_dict={
  "pk": 5,
  "model_class": "Company",
  "name": "New Company",
  "json_extra_info": {
      "cat": "joe"
  },
  "json_dimensions": {
      "dim1": "test_save"
  }
})
```

### Deleting objects

Use `delete` to remove a single object by primary key. Some model
classes soft-delete (`deleted=True`) instead of removing the row.

Pass ``force_delete=True`` to request a hard delete when the backend
supports it (default ``False``).

```python
microservice.delete(model_class="Company", pk=5)

microservice.delete(
    model_class="Company", pk=5, force_delete=True)
```

Use `delete_many` with `filter_dict` and `exclude_dict` to remove
multiple rows. ``force_delete`` is accepted on the simple endpoint but
raises ``NotImplementedError`` when set to ``True`` until backend
support is complete.

### Actions: listing and executing

Each `model_class` can expose actions, regular or static (not tied to
an object). List available actions with `list_actions`:

```python
resp_list_actions = microservice.list_actions(
    model_class="Company")
# [
#   {
#     "action_name": "duplicate",
#     "doc_string": "Doc string of the function",
#     "info": "Duplicate the company at the database.",
#     "is_static_function": false,
#     "parameters": {
#       "suffix": {
#         "default_value": "new ",
#         "required": false,
#         "type": "bool"
#       },
#       "clone_id": {
#         "default_value": None,
#         "required": true,
#         "type": "bool"
#       }
#     }
#   },
#   {
#     "action_name": "create_company_from_holding",
#     "doc_string": "Doc string of the function",
#     "info": "Create a company associated to a holding.",
#     "is_static_function": true,
#     "parameters": {
#       "holding_name": {
#         "default_value": None,
#         "required": true,
#         "type": "str"
#       },
#       "parameters": {
#         "default_value": {},
#         "required": false,
#         "type": "dict"
#       }
#     }
#   }
# ]
```

Execute an action with `execute_action`:

```python
microservice.execute_action(
    model_class="Company", pk=1, action="duplicate", parameters={
        "clone_id": True})

microservice.execute_action(
    model_class="Company", action="create_company_from_holding", parameters={
        "holding_name": "Holding one",
        "parameters": {"parm1": 1, "param2": 2}})
```

### Pivot

Use ``fields`` to restrict columns returned by ``pivot`` and
``parallel_pivot`` (same meaning as on ``list``). ``parallel_pivot`` also
forwards ``limit`` and ``base_filter_skip`` to each ``pivot`` call. The
``variables`` argument is deprecated; when you pass only ``fields``, the
client sends that list in the pivot request payload.

```python
microservice.pivot(
    model_class="Company",
    columns=["status"],
    fields=["name", "holding_name"],
    filter_dict={"status": "active"},
)
```

Use ``pivot_by_chunks`` for large pivot result sets. Each chunk uses
``order_by=['id']`` on the API and an ``id__gt`` cursor. Pass
``order_by`` with ``'column'`` or ``'-column'`` to sort the merged
``DataFrame`` after all chunks are loaded. ``limit`` and non-empty
``order_by`` cannot be used together.

```python
df = microservice.pivot_by_chunks(
    model_class="Company",
    fields=["id", "name", "status"],
    filter_dict={"status": "active"},
    order_by=["name", "-id"],
)
```

## Disabling ETL triggers

``save``, ``delete``, and ``execute_action`` accept an optional
``disable_etl_trigger`` query parameter (default ``False``). Set it to
``True`` to skip backend ETL triggers on that request.

Parallel helpers ``parallel_save``, ``parallel_delete``, and
``parallel_execute_action`` forward the same flag as a single ``bool``
or a per-request ``list[bool]``.

```python
microservice.save(obj_dict={...}, disable_etl_trigger=True)

microservice.delete(
    model_class="Company", pk=5, disable_etl_trigger=True)

microservice.parallel_save(
    list_obj_dict=objects, disable_etl_trigger=True)
```

## Parallel partial failures

Pass ``error_handler`` on any ``parallel_*`` helper (or
``parallel_call``) when some tasks may fail and the batch should
continue (for example partial ``parallel_save``).

The callback is **not** ``PumpWoodMicroService.error_handler`` (HTTP
JSON errors). On a failed task the runner calls
``error_handler(index=..., args=..., error=...)`` with a normalized
exception.

Pass a bare callable with those parameter names, or wrap it in
``ParallelTaskErrorHandler`` so the signature is checked at
construction time. Invalid callables raise ``PumpWoodWrongParameters``.
Any other return value from the handler raises
``PumpWoodNotImplementedError``.

| Handler outcome | Effect |
|-----------------|--------|
| Raises | Batch aborts |
| Returns ``None`` | Task marked ``ParallelErrorSentinel``; batch continues |
| Returns an ``Exception`` | That error is raised (same rules as unhandled) |
| Returns anything else | ``PumpWoodNotImplementedError``; batch aborts |

``filter_errors`` defaults to ``True``: return a flat list of successes
only. Set ``filter_errors=False`` to get
``{"result": [...], "errors": [ParallelErrorSentinel, ...]}`` (task
order preserved in each list). ``errors`` holds ``ParallelErrorSentinel``
instances (index, args, error). Use ``result`` for ``pd.DataFrame(...)``
when needed.

```python
import pandas as pd

failed = []


def log_save_error(index, args, error):
    failed.append({"index": index, "obj_dict": args.get("obj_dict")})
    if error.status_code in (401, 403):
        return error
    return None


from pumpwood_communication.microservice_abc.parallel import (
    ParallelTaskErrorHandler,
)

handler = ParallelTaskErrorHandler(log_save_error)
# Same as error_handler=log_save_error; coerce wraps bare callables.
out = microservice.parallel_save(
    list_obj_dict=objects,
    error_handler=handler,
    filter_errors=False,
)
saved = pd.DataFrame(out["result"])
error_sentinels = out["errors"]
```

Console progress: ``.`` success, ``x`` handled failure, ``|`` end of batch.

## Triggering ETL processes

Use ``trigger_etl_process`` when a worker or script must run ETL
matching rules explicitly (for example after a custom pipeline step).
The client calls ``ETLTrigger.process_matching_triggers`` on the API.
If ``pumpwood-etl-app`` is not registered at Kong, the method returns
``None`` and sends no request.

``trigger_type`` is one of ``create``, ``update``, ``delete``,
``action``, or ``process_finish``. Pass ``object_id`` when the trigger
targets a row; pass ``action_name`` when ``trigger_type`` is
``action``. Optional ``process_name`` limits which ETL rules match;
``parameters`` forwards extra context. ``send_to_rabbitmq`` defaults to
``True``.

```python
microservice.trigger_etl_process(
    model_class="Company",
    trigger_type="update",
    object_id=5,
)

microservice.trigger_etl_process(
    model_class="Company",
    trigger_type="action",
    object_id=5,
    action_name="duplicate",
    parameters={"clone_id": True},
)
```

### Other functions
Other methods are documented in their docstrings. Some of the helpers
on `PumpWoodMicroService`:

- clone
- error_handler
- request_post
- request_get
- request_delete
- list_registered_routes
- list_registered_endpoints
- list
- list_without_pag
- list_by_chunks
- list_dimentions
- list_dimention_values
- list_one
- retrieve
- retrieve_file
- retrieve_streaming_file
- save
- save_streaming_file
- delete
- remove_file_field
- delete_many
- list_actions
- execute_action
- trigger_etl_process
- search_options
- fill_options
- pivot
- pivot_by_chunks
- bulk_save
- parallel_request_get
- parallel_request_post
- parallel_request_delete
- parallel_retrieve
- parallel_list
- parallel_list_without_pag
- parallel_list_by_chunks
- parallel_list_one
- parallel_save
- parallel_delete
- parallel_delete_many
- parallel_execute_action
- parallel_bulk_save
- parallel_pivot
- parallel_call (``ABCParallelBaseMicroservice``; ``error_handler``,
  ``filter_errors``)
- ParallelErrorSentinel, ParallelTaskErrorHandler,
  ParallelErrorHandlerInput, coerce_parallel_task_error_handler,
  is_parallel_error_sentinel, partition_parallel_results
- finalize_parallel_output (``ABCParallelBaseMicroservice``)
