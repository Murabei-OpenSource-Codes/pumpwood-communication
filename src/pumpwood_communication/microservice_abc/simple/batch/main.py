"""Module for Simple Batch end-points of microservice."""
import sys
import copy
import pandas as pd
from abc import ABC
from loguru import logger
from typing import List, Union, Dict, Any
from multiprocessing import Pool

# Local imports
from pumpwood_communication.config import (
    PUMPWOOD_COMUNICATION__N_PARALLEL, PIVOT_CHUNK_SIZE)
from pumpwood_communication.microservice_abc.base import (
    PumpWoodMicroServiceBase)
from pumpwood_communication.exceptions import (
    PumpWoodException, PumpWoodQueryException)
from pumpwood_communication.serializers import CompositePkBase64Converter
from pumpwood_communication.microservice_abc.simple.batch.aux import (
    AuxFlatListByChunks)
from pumpwood_communication.misc import unpack_dict_columns


class ABCSimpleBatchMicroservice(ABC, PumpWoodMicroServiceBase):
    """Abstract class for batch end-points."""

    @staticmethod
    def _build_aggregate_url(model_class: str):
        return "rest/%s/aggregate/" % (model_class.lower(),)

    def aggregate(self, model_class: str, group_by: List[str] | str, agg: dict,
                  filter_dict: None | dict = None, exclude_dict: dict = None,
                  order_by: List[str] = None, auth_header: dict = None,
                  limit: int = None, as_dataframe: bool = False,
                  show_deleted: bool = False,
                  base_filter_skip: list[str] = None) -> pd.DataFrame:
        """Run an aggregate query on the model and return grouped results.

        Avaiable aggregate functions:
            - **sum:** Sum.
            - **mean:** Mean.
            - **count:** Count.
            - **min:** Minimum.
            - **max:** Maximum.
            - **stddev_pop:** Population standard deviation.
            - **stddev_samp:** Sample standard deviation.
            - **var_pop:** Population variance.
            - **var_samp:** Sample variance.
            - **std:** Sample standard deviation.
            - **var:** Sample variance.

        Args:
            model_class (str):
                Model class of the end-point that will be aggregated.
            group_by (List[str] | str):
                List of the fields that will be used on aggregation as
                group by. If a string is passed as argument, it will be
                considered the sigle group_by column.
            agg (dict):
                A dictionary with dictionary items as `field` and `function`
                specifing the field that will be aggregated using a function.

                The dictinary keys will be used to return the results as
                columns.
            show_deleted (bool):
                If deleted data should be returned.
            filter_dict (dict):
                Filter that will be applied before the aggregation.
            exclude_dict (dict):
                Exclude clause that will be applied before the aggregation.
            order_by (list):
                Ordenation acording to grouping elements. It can be used
                fields created as keys of agg dictinary.
            auth_header (dict):
                Authentication header used to impersonation of user.
            limit (int):
                Limit number of returned row at aggregation query.
            as_dataframe (bool):
                If result should be returned as a dataframe. The columns
                will be set to match the group_by and agg arguments, this
                way empty dataframe with respect the columns.
            base_filter_skip (list[str]):
                Base query filters to skip (requires superuser).

        Returns:
            Return a DataFrame with aggregation results.

        Example:
            ```
            microservice.aggregate(
                model_class="ToLoadCalendar",
                group_by=["calendar_id"],
                agg={
                    "n": {"field": "id", "function": "count"},
                    "mean": {"field": "value", "function": "mean"
                }})
            ```
        """
        filter_dict = {} if filter_dict is None else filter_dict
        exclude_dict = {} if exclude_dict is None else exclude_dict
        order_by = [] if order_by is None else order_by

        # If group_by is a string, convert to a list with this string
        group_by = [group_by] if isinstance(group_by, str) else group_by
        if not isinstance(group_by, (list, tuple, set)):
            error_msg = "Argument `group_by` must be list, tuple, set or str."
            raise TypeError(error_msg)
        if not isinstance(agg, (dict)):
            error_msg = "Argument `agg` must be dict."
            raise TypeError(error_msg)

        base_filter_skip = self._resolve_base_filter_skip(
            base_filter_skip)

        url_str = self._build_aggregate_url(model_class=model_class)
        data = {
            'agg': agg, 'group_by': group_by, 'filter_dict': filter_dict,
            'exclude_dict': exclude_dict, 'order_by': order_by,
            'limit': limit, 'show_deleted': show_deleted}
        return_data = self.request_post(
            url=url_str, data=data, auth_header=auth_header,
            parameters={'base_filter_skip': base_filter_skip})
        if not as_dataframe:
            return return_data
        else:
            # Return the results as a dataframe using the group_by columns
            # and the columns created at aggregation to ensure that
            # even empty results would have the correct columns
            return_columns = group_by + list(agg.keys())
            return pd.DataFrame(return_data, columns=return_columns)

    @staticmethod
    def _build_pivot_url(model_class):
        return "rest/%s/pivot/" % (model_class.lower(), )

    def pivot(self, model_class: str, columns: None | List[str] = None,
              format: str = 'list', filter_dict: dict = None,
              exclude_dict: dict = None, order_by: List[str] = None,
              variables: List[str] = None, fields: List[str] = None,
              show_deleted: bool = False,
              add_pk_column: bool = False, auth_header: dict = None,
              as_dataframe: bool = False, limit: int = None,
              base_filter_skip: list[str] = None
              ) -> Union[List[dict], Dict[str, list], pd.DataFrame]:
        """Pivot object data acording to columns specified.

        Pivoting per-se is not usually used, beeing the name of the function
        a legacy. Normality data transformation is done at the client level.

        Args:
            model_class (str):
                Model class to check search parameters.
            columns (List[str]):
                List of fields to be used as columns when pivoting the data.
            format (str):
                Format to be used to convert pandas.DataFrame to
                dictionary, must be in ['dict','list','series',
                'split', 'records','index'].
            filter_dict (dict):
                Same as list function.
            exclude_dict (dict):
                Same as list function.
            order_by (List[str]):
                 Same as list function.
            fields (List[str]):
                List of the fields to be returned, if None, the default
                variables will be returned. Same as fields on list functions.
            variables (List[str]):
                List of the fields to be returned, if None, the default
                variables will be returned. Same as fields on list functions.
                **DEPRECTED** use fields.
            show_deleted (bool):
                Fields with deleted column will have objects with deleted=True
                omited from results. show_deleted=True will return this
                information.
            add_pk_column (bool):
                If add pk values of the objects at pivot results. Adding
                pk key on pivot end-points won't be possible to pivot since
                pk is unique for each entry.
            auth_header (dict):
                Auth header to substitute the microservice original
                at the request (user impersonation).
            limit (int):
                Maximum number of rows returned by the pivot request.
                Defaults to None (no limit).
            as_dataframe (bool):
                If results should be returned as a dataframe.
            base_filter_skip (list[str]):
                Base query filters to skip (requires superuser).

        Returns:
            Return a list or a dictinary depending on the format set on
            format parameter.

        Raises:
            PumpWoodException:
                'Columns must be a list of elements.'. Indicates that the list
                argument was not a list.
            PumpWoodException:
                'Column chosen as pivot is not at model variables'. Indicates
                that columns that were set to pivot are not present on model
                variables.
            PumpWoodException:
                "Format must be in ['dict','list','series','split',
                'records','index']". Indicates that format set as paramenter
                is not implemented.
            PumpWoodException:
                "Can not add pk column and pivot information". If
                add_pk_column is True (results will have the pk column), it is
                not possible to pivot the information (pk is an unique value
                for each object, there is no reason to pivot it).
            PumpWoodException:
                "'value' column not at melted data, it is not possible
                to pivot dataframe.". Indicates that data does not have a value
                column, it must have it to populate pivoted table.
        """
        # Deprect variables argument
        if variables is not None:
            msg = (
                "Deprecation Warning: pivot variable is deprected, "
                "you should use fields instead")
            logger.warning(msg)
        fields = fields if fields is not None else variables

        filter_dict = {} if filter_dict is None else filter_dict
        exclude_dict = {} if exclude_dict is None else exclude_dict
        order_by = [] if order_by is None else order_by
        columns = [] if columns is None else columns

        base_filter_skip = self._resolve_base_filter_skip(
            base_filter_skip)

        url_str = self._build_pivot_url(model_class)
        post_data = {
            'columns': columns, 'format': format,
            'filter_dict': filter_dict, 'exclude_dict': exclude_dict,
            'order_by': order_by, "variables": fields,
            "show_deleted": show_deleted, "add_pk_column": add_pk_column,
            "limit": limit}
        pivot_results = self.request_post(
            url=url_str, data=post_data, auth_header=auth_header,
            parameters={'base_filter_skip': base_filter_skip})

        if not add_pk_column:
            if as_dataframe:
                # If passed, set the fields as columns to ensure empty
                # dataframes to have the correct fields
                return pd.DataFrame(pivot_results, columns=fields)
            else:
                return pivot_results
        else:
            # If passed, set the fields as columns to ensure empty
            # dataframes to have the correct fields
            pd_pivot_results = pd.DataFrame(pivot_results, columns=fields)
            if len(pd_pivot_results) != 0:
                fill_options = self.fill_options(
                    model_class=model_class, auth_header=auth_header)
                primary_keys_data = fill_options["pk"]
                # Allow legacy pk definition and actual that uses extra_info
                primary_keys = primary_keys_data\
                    .get('extra_info', {})\
                    .get('columns', primary_keys_data['column'])
                pd_pivot_results["pk"] = pd_pivot_results[primary_keys].apply(
                    CompositePkBase64Converter.dump,
                    primary_keys=primary_keys, axis=1)
            if as_dataframe:
                return pd_pivot_results
            else:
                return pd_pivot_results.to_dict(format)

    def _aux_order_pivot_results(self, order_by: List[str],
                                 pivot_results: pd.DataFrame) -> pd.DataFrame:
        """Sort a pivot DataFrame with PumpWood ``order_by`` conventions.

        Chunked ``pivot`` calls always use ``order_by=['id']`` on the API.
        Apply the caller's ``order_by`` on the concatenated result here
        (for example ``['col1', '-col2']``).

        Args:
            order_by (List[str]):
                Sort columns; a leading ``-`` means descending. ``None`` or
                an empty list returns ``pivot_results`` unchanged.
            pivot_results (pd.DataFrame):
                Combined pivot data to sort.

        Returns:
            pd.DataFrame:
                Sorted frame when ``order_by`` is non-empty.

        Raises:
            PumpWoodException:
                If any sort column is missing from ``pivot_results``.
        """
        if order_by is None or len(order_by) == 0:
            return pivot_results.reset_index(drop=True)

        by_columns = []
        ascending_flags = []
        for column_spec in order_by:
            if column_spec.startswith("-"):
                by_columns.append(column_spec[1:])
                ascending_flags.append(False)
            else:
                by_columns.append(column_spec)
                ascending_flags.append(True)

        missing = set(by_columns) - set(pivot_results.columns)
        if missing:
            msg = (
                "order_by columns missing from pivot result: "
                "{missing}".format(missing=sorted(missing)))
            raise PumpWoodException(message=msg)

        return pivot_results.sort_values(
            by=by_columns, ascending=ascending_flags)\
            .reset_index(drop=True)

    def pivot_by_chunks(self, model_class: str,
                        chunk_size: int = None,
                        filter_dict: dict = None,
                        exclude_dict: dict = None,
                        fields: List[str] = None,
                        order_by: List[str] = None,
                        show_deleted: bool = False,
                        auth_header: dict = None,
                        limit: int = None,
                        base_filter_skip: list[str] = None,
                        ) -> pd.DataFrame:
        """Fetch pivot rows in chunks using primary-key cursor pagination.

        Repeatedly calls ``pivot`` with ``order_by=['id']``, ``format='list'``,
        ``add_pk_column=True``, and ``as_dataframe=True``. After each chunk,
        updates ``id__gt`` from the maximum ``id`` in the chunk. Caller
        ``order_by`` (for example ``['col1', '-col2']``) is applied on the
        merged result via ``_aux_order_pivot_results``, not on the API.
        ``limit`` and non-empty ``order_by`` cannot be used together.

        Args:
            model_class (str):
                Model class of the end-point.
            chunk_size (int):
                Maximum rows per ``pivot`` call. Defaults to
                ``PIVOT_CHUNK_SIZE``.
            filter_dict (dict):
                Filter dictionary for the query. Defaults to ``{}``.
                May include ``id__gt`` as the starting cursor.
            exclude_dict (dict):
                Exclude dictionary for the query. Defaults to ``{}``.
            fields (List[str]):
                Fields forwarded to ``pivot``.
            order_by (List[str]):
                Sort columns applied after all chunks are merged; a leading
                ``-`` means descending. Defaults to no client-side sort.
            show_deleted (bool):
                Forwarded to ``pivot``. Defaults to False.
            auth_header (dict):
                Authentication header for user impersonation.
            limit (int):
                Maximum total rows across chunks. None for no cap. Must be
                greater than 0 when set. Not allowed with non-empty
                ``order_by``.
            base_filter_skip (list[str]):
                Forwarded to each ``pivot`` chunk call.

        Returns:
            pd.DataFrame:
                Merged pivot results, optionally sorted and truncated to
                ``limit``.

        Raises:
            PumpWoodException:
                If ``limit`` is not positive, if ``limit`` and ``order_by``
                are both set, if sort columns are missing from the result,
                or if a chunk request fails.
        """
        chunk_size = chunk_size if chunk_size is not None else PIVOT_CHUNK_SIZE

        # Check if id is passed as filter id__gt, if so use it as min_id
        # and them paginate over it
        filter_dict = {} if filter_dict is None else filter_dict
        min_id = filter_dict.get('id__gt', 0)
        filter_dict['id__gt'] = min_id

        # The order is applied after the results are fetched, so limit can not
        # be set if order_by is set
        if limit is not None and limit <= 0:
            raise PumpWoodException(
                message="Limit must be greater than 0, received {limit}",
                payload={"limit": limit})
        if limit is not None and order_by is not None and len(order_by) > 0:
            raise PumpWoodException(
                message="Limit can not be set if order_by is set",
                payload={
                    "limit": limit,
                    "order_by": order_by})

        # Fetch the first chunk
        pivot_results = self.pivot(
            model_class=model_class, columns=None, format='list',
            filter_dict=filter_dict, exclude_dict=exclude_dict, fields=fields,
            order_by=['id'], show_deleted=show_deleted,
            auth_header=auth_header, add_pk_column=True, as_dataframe=True,
            limit=chunk_size, base_filter_skip=base_filter_skip)

        if len(pivot_results) == 0:
            return self._aux_order_pivot_results(
                order_by=order_by, pivot_results=pivot_results)

        if limit is not None and len(pivot_results) >= limit:
            all_data = self._aux_order_pivot_results(
                order_by=order_by, pivot_results=pivot_results)
            return all_data.head(limit)

        if len(pivot_results) < chunk_size:
            all_data = self._aux_order_pivot_results(
                order_by=order_by, pivot_results=pivot_results)
            if limit is not None:
                return all_data.head(limit)
            return all_data

        pivot_results_list = [pivot_results]
        n_total_rows = len(pivot_results)
        min_id = int(pivot_results["id"].max())
        filter_dict['id__gt'] = min_id
        while True:
            msg = (
                "Fetching pivot chunk {chunk_number} of {chunk_size} rows. "
                "Min id: {min_id}")
            logger.info(
                msg,
                min_id=min_id,
                chunk_number=len(pivot_results_list) + 1,
                chunk_size=chunk_size)
            pivot_results = self.pivot(
                model_class=model_class, columns=None, filter_dict=filter_dict,
                exclude_dict=exclude_dict, fields=fields, order_by=['id'],
                show_deleted=show_deleted, auth_header=auth_header,
                add_pk_column=True, as_dataframe=True, limit=chunk_size,
                base_filter_skip=base_filter_skip)
            if len(pivot_results) == 0:
                break

            pivot_results_list.append(pivot_results)
            min_id = int(pivot_results["id"].max())
            filter_dict['id__gt'] = min_id
            n_total_rows += len(pivot_results)

            if len(pivot_results) < chunk_size:
                break
            if limit is not None and n_total_rows >= limit:
                break

        # Merge all results and sort them
        combined_results = pd.concat(pivot_results_list)
        all_data = self._aux_order_pivot_results(
            order_by=order_by, pivot_results=combined_results)\
            .reset_index(drop=True)
        if limit is not None:
            return all_data.head(limit)
        else:
            return all_data

    def _flat_list_by_chunks_helper(self, args):
        try:
            # Unpacking arguments
            model_class = args["model_class"]
            filter_dict = args["filter_dict"]
            exclude_dict = args["exclude_dict"]
            fields = args["fields"]
            show_deleted = args["show_deleted"]
            auth_header = args["auth_header"]
            chunk_size = args["chunk_size"]
            base_filter_skip = args["base_filter_skip"]

            temp_filter_dict = copy.deepcopy(filter_dict)
            url_str = self._build_pivot_url(model_class)
            max_pk = 0

            # Fetch data until an empty result is returned
            list_dataframes = []
            while True:
                sys.stdout.write(".")
                sys.stdout.flush()
                temp_filter_dict["id__gt"] = max_pk
                post_data = {
                    'format': 'list',
                    'filter_dict': temp_filter_dict,
                    'exclude_dict': exclude_dict,
                    'order_by': ["id"], "variables": fields,
                    "show_deleted": show_deleted,
                    "limit": chunk_size,
                    "add_pk_column": True}
                temp_dateframe = pd.DataFrame(self.request_post(
                    url=url_str, data=post_data, auth_header=auth_header,
                    parameters={'base_filter_skip': base_filter_skip}))

                # Break if results are less than chunk size, so no more results
                # are avaiable
                if len(temp_dateframe) < chunk_size:
                    list_dataframes.append(temp_dateframe)
                    break

                max_pk = int(temp_dateframe["id"].max())
                list_dataframes.append(temp_dateframe)

            if len(list_dataframes) == 0:
                return pd.DataFrame()
            else:
                return pd.concat(list_dataframes)
        except Exception as e:
            raise Exception("Exception at flat_list_by_chunks:", str(e))

    def flat_list_by_chunks(self, model_class: str, filter_dict: dict = None,
                            exclude_dict: dict = None,
                            fields: List[str] = None,
                            show_deleted: bool = False,
                            auth_header: dict = None,
                            chunk_size: int = 1000000,
                            n_parallel: int = None,
                            create_composite_pk: bool = False,
                            start_date: str = None,
                            end_date: str = None,
                            time_column: str = 'time',
                            base_filter_skip: list[str] = None
                            ) -> pd.DataFrame:
        """Incrementally fetch data from pivot end-point.

        Fetch data from pivot end-point paginating by id of chunk_size length.

        If table is partitioned it will split the query acording to partition
        to facilitate query at the database.

        If start_date and end_date are set, also breaks the query by month
        retrieving each month data in parallel.

        Args:
            model_class (str):
                Model class to be pivoted.
            filter_dict (dict):
                Dictionary to to be used in objects.filter argument
                (Same as list end-point).
            exclude_dict (dict):
                Dictionary to to be used in objects.exclude argument
                (Same as list end-point).
            fields (List[str] | None):
                List of the variables to be returned,
                if None, the default variables will be returned.
                If fields is set, dataframe will return that columns
                even if data is empty.
            start_date (datetime | str):
                Set a begin date for the query. If begin and end date are
                set, query will be splited with chucks by month that will be
                requested in parallel.
            end_date (datetime | str):
                Set a end date for the query. If begin and end date are
                set, query will be splited with chucks by month that will be
                requested in parallel.
            show_deleted (bool):
                If deleted data should be returned.
            auth_header (dict):
                Auth header to substitute the microservice original
                at the request (user impersonation).
            chunk_size (int):
                Limit of data to fetch per call.
            n_parallel (int):
                Number of parallel process to perform.
            create_composite_pk (bool):
                If true and table has a composite pk, it will create pk
                value based on the hash on the json serialized dictionary
                of the components of the primary key.
            time_column (str):
                Column that will be considered on the partitioning of data
                fetch.
            base_filter_skip (list[str]):
                Base query filters to skip on each pivot chunk request.

        Returns:
            Returns a dataframe with all information fetched.

        Raises:
            No particular raise.
        """
        # Set empty dictionary for dictionary arguments
        filter_dict = {} if filter_dict is None else filter_dict
        exclude_dict = {} if exclude_dict is None else exclude_dict
        original_fields = None if fields is None else fields

        base_filter_skip = self._resolve_base_filter_skip(
            base_filter_skip)

        if n_parallel is None:
            n_parallel = PUMPWOOD_COMUNICATION__N_PARALLEL

        fill_options = self.fill_options(
            model_class=model_class, auth_header=auth_header)

        # Retrieve PK infomration about primary_key and partitions
        primary_keys = fill_options["pk"]["extra_info"]['columns']
        # partition = fill_options["pk"]["extra_info"]['partition']

        # Add all primary keys fields to query if create_composite_pk is
        # set true
        if create_composite_pk and fields is not None:
            fields = list(set(fields) | set(primary_keys))

        # Create a list of month and include start and end dates if not at
        # the beginning of a month
        month_sequence = None
        if (start_date is not None) and (end_date is not None):
            month_sequence = AuxFlatListByChunks.build_month_partitions(
                start_date=start_date,
                end_date=end_date)
        elif (start_date is not None) or (end_date is not None):
            # To create the partitions is necessary to have both start and end
            # date.
            msg = (
                "To break query in chunks using start_date and end_date "
                "both must be set.\n- start_date: {start_date}\n"
                "- end_date: {end_date}")
            raise PumpWoodException(
                message=msg, payload={
                    "start_date": start_date,
                    "end_date": end_date})

        pool_arguments = AuxFlatListByChunks.build_query_partitions(
            model_class=model_class,
            time_partitions=month_sequence,
            filter_dict=filter_dict,
            exclude_dict=exclude_dict,
            fields=fields,
            time_column=time_column,
            show_deleted=show_deleted,
            auth_header=auth_header,
            chunk_size=chunk_size,
            base_filter_skip=base_filter_skip)

        # Perform parallel calls to backend each chucked by chunk_size
        print("## Starting parallel flat list: %s" % len(pool_arguments))
        resp_df = None
        try:
            with Pool(n_parallel) as p:
                results = p.map(
                    self._flat_list_by_chunks_helper,
                    pool_arguments)
            if len(results) != 0:
                resp_df = pd.concat(results)\
                    .reset_index(drop=True)
            else:
                resp_df = pd.DataFrame(columns=fields)
        except Exception as e:
            PumpWoodException(message=str(e))
        print("\n## Finished parallel flat list: %s" % len(pool_arguments))

        # Add the primary key as a column to the dataframe
        resp_df = AuxFlatListByChunks.add_pk_column(
            create_composite_pk=create_composite_pk,
            primary_key_list=primary_keys,
            data=resp_df)

        # Limit the return fields
        if original_fields is not None:
            if create_composite_pk:
                return pd.DataFrame(
                    resp_df, columns=['pk'] + original_fields)
            else:
                return pd.DataFrame(
                    resp_df, columns=original_fields)
        else:
            return resp_df

    def get_pks_from_unique_field(self, model_class: str, field: str,
                                  values: List[Any],
                                  base_filter_skip: list[str] = None
                                  ) -> pd.DataFrame:
        """Get pk using unique fields values.

        Use unique field values to retrieve pk of the objects. This end-point
        is usefull for retrieving pks of the objects associated with unique
        fields such as `description` (unique on most model of pumpwood).

        ```python
        # Using description to fetch pks from objects
        data: pd.DataFrame = [data with unique description but without pk]
        data['attribute_id'] = microservice.get_pks_from_unique_field(
            model_class="DescriptionAttribute",
            field="description", values=data['attribute'])['pk']

        # Using a dimension key to fetch pk of the objects, dimension
        # key must be unique
        data['georea_id'] = microservice.get_pks_from_unique_field(
            model_class="DescriptionGeoarea", field="dimension->city",
            values=data['city'])['pk']
        ```

        Args:
            model_class:
                Model class of the objects.
            field:
                Unique field to fetch pk. It is possible to use dimension keys
                as unique field, for that use `dimension->[key]` notation.
            values:
                List of the unique fields used to fetch primary keys.
            base_filter_skip (list[str]):
                Forwarded to ``list_without_pag`` lookups.

        Return:
            Return a dataframe in same order as values with columns:
            - **pk**: Correspondent primary key of the unique value.
            - **[field]**: Column with same name of field argument,
                correspondent to pk.

        Raises:
            PumpWoodQueryException:
                Raises if field is not found on the model and it is note
                associated with a dimension tag.
            PumpWoodQueryException:
                Raises if `field` does not have a unique restriction on
                database. Dimension keys does not check for uniqueness on
                database, be carefull not to duplicate the lines.
        """
        is_dimension_tag = 'dimensions->' in field
        if not is_dimension_tag:
            fill_options = self.fill_options(model_class=model_class)
            field_details = fill_options.get(field)
            if field_details is None:
                msg = (
                    "Field is not a dimension tag and not found on model "
                    "fields. Field [{field}]")
                raise PumpWoodQueryException(
                    message=msg, payload={"field": field})

            is_unique_field = field_details.get("unique", False)
            if not is_unique_field:
                msg = "Field [{field}] to get pk from is not unique"
                raise PumpWoodQueryException(
                    message=msg, payload={"field": field})

        filter_dict = {field + "__in": list(set(values))}
        pk_map = None
        if not is_dimension_tag:
            list_results = pd.DataFrame(self.list_without_pag(
                model_class=model_class, filter_dict=filter_dict,
                fields=["pk", field],
                base_filter_skip=base_filter_skip), columns=["pk", field])
            pk_map = list_results.set_index(field)["pk"]

        # If is dimension tag, fetch dimension and unpack it
        else:
            dimension_tag = field.split("->")[1]
            list_results = pd.DataFrame(self.list_without_pag(
                model_class=model_class, filter_dict=filter_dict,
                fields=["pk", "dimensions"],
                base_filter_skip=base_filter_skip))
            pk_map = {}
            if len(list_results) != 0:
                pk_map = list_results\
                    .pipe(unpack_dict_columns, columns=["dimensions"])\
                    .set_index(dimension_tag)["pk"]

        values_series = pd.Series(values)
        return pd.DataFrame({
            "pk": values_series.map(pk_map).to_numpy(),
            field: values_series
        })
