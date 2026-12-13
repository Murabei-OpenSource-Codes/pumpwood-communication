"""Tests for base_filter_skip on batch and parallel pivot helpers."""
import unittest
from unittest.mock import patch

import pandas as pd

from pumpwood_communication.microservices import PumpWoodMicroService


class TestBatchBaseFilterSkip(unittest.TestCase):
    """Assert request parameters match superuser resolution rules."""

    def setUp(self):
        self.ms = PumpWoodMicroService(
            server_url="http://test/",
            username="u",
            password="p",
        )
        self.ms._PumpWoodMicroServiceBase__user = {
            "is_superuser": False,
        }

    @patch.object(PumpWoodMicroService, "request_post", return_value=[])
    def test_aggregate_regular_user_default_skip_empty(
            self, mock_post):
        self.ms.aggregate(
            model_class="Company",
            group_by="id",
            agg={"n": {"field": "id", "function": "count"}},
            as_dataframe=False,
        )
        parameters = mock_post.call_args.kwargs["parameters"]
        self.assertEqual(parameters["base_filter_skip"], [])

    @patch.object(PumpWoodMicroService, "request_post", return_value=[])
    def test_aggregate_superuser_default_skip_all(self, mock_post):
        self.ms._PumpWoodMicroServiceBase__user = {
            "is_superuser": True,
        }
        self.ms.aggregate(
            model_class="Company",
            group_by="id",
            agg={"n": {"field": "id", "function": "count"}},
            as_dataframe=False,
        )
        parameters = mock_post.call_args.kwargs["parameters"]
        self.assertEqual(parameters["base_filter_skip"], ["ALL"])

    @patch.object(PumpWoodMicroService, "request_post", return_value=[])
    def test_pivot_explicit_skip_not_overridden(self, mock_post):
        explicit = ["custom_skip"]
        self.ms.pivot(
            model_class="Company",
            fields=["id"],
            base_filter_skip=explicit,
        )
        parameters = mock_post.call_args.kwargs["parameters"]
        self.assertEqual(parameters["base_filter_skip"], explicit)

    @patch.object(
        PumpWoodMicroService,
        "pivot",
        return_value=pd.DataFrame(columns=["id"]),
    )
    def test_pivot_by_chunks_forwards_base_filter_skip(self, mock_pivot):
        explicit = ["row_perm"]
        self.ms.pivot_by_chunks(
            model_class="Company",
            fields=["id"],
            base_filter_skip=explicit,
        )
        mock_pivot.assert_called()
        passed = mock_pivot.call_args.kwargs["base_filter_skip"]
        self.assertEqual(passed, explicit)

    @patch.object(
        PumpWoodMicroService,
        "finalize_parallel_output",
        return_value=[],
    )
    @patch.object(PumpWoodMicroService, "parallel_call", return_value=[])
    def test_parallel_pivot_forwards_base_filter_skip(
            self, mock_parallel, _mock_finalize):
        skip = ["ALL"]
        self.ms.parallel_pivot(
            model_class="Company",
            list_args=[{
                "filter_dict": {},
                "exclude_dict": {},
            }],
            fields=["id"],
            base_filter_skip=skip,
        )
        function_args = mock_parallel.call_args.kwargs["function_args"]
        self.assertEqual(function_args[0]["base_filter_skip"], skip)


if __name__ == "__main__":
    unittest.main()