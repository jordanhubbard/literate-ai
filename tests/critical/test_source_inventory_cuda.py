"""CUDA proposals require technology evidence, preserving every input byte."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from literate_ai.source_to_specification.inventory import (
    FlavorSignal,
    SourceFileClassification,
    inventory_source,
)

CUDA = FlavorSignal("cuda", "accelerator")
HEADER = (
    b"// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES.\n"
    b"// SPDX-License-Identifier: Apache-2.0\n"
)


class SourceInventoryCudaTests(unittest.TestCase):
    def observe(self, name, content):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            entry = inventory_source(path).entries[0]
            self.assertEqual(path.read_bytes(), content)
            self.assertEqual(
                entry.content_digest, "sha256:" + hashlib.sha256(content).hexdigest()
            )
            return entry

    def test_attribution_and_vendor_names_do_not_add_cuda(self):
        for name, content in (
            (
                "lib.rs",
                HEADER + b"pub fn identity(value: u64) -> u64 { value }\n",
            ),
            (
                "nvidia.rs",
                b'pub const VENDOR: &str = "NVIDIA";\n'
                b"pub fn identity(value: u64) -> u64 { value }\n",
            ),
            (
                "vendor.py",
                b"# SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES.\n"
                b'raise RuntimeError("inert inventory must not execute input")\n',
            ),
        ):
            with self.subTest(name=name):
                entry = self.observe(name, content)
                self.assertEqual(entry.classification, SourceFileClassification.SOURCE)
                self.assertNotIn(CUDA, entry.flavor_signals)

    def test_cuda_attribution_metadata_is_not_a_runtime_requirement(self):
        for header in (
            b"// SPDX-License-Identifier: LicenseRef-NVIDIA-CUDA\n",
            b"\xef\xbb\xbf// SPDX-License-Identifier: LicenseRef-NVIDIA-CUDA\n",
            b"/* Copyright (c) NVIDIA CUDA contributors. */\n",
            b"// SPDX-FileCopyrightText: NVIDIA CUDA contributors.\n",
        ):
            with self.subTest(header=header):
                entry = self.observe(
                    "identity.cpp",
                    header + b"int identity(int value) { return value; }\n",
                )
                self.assertNotIn(CUDA, entry.flavor_signals)

    def test_cuda_compiler_headers_and_runtime_or_driver_apis_remain_visible(self):
        for name, content in (
            ("Makefile", b"build:\n\tnvcc -c kernel.cu\n"),
            ("CMakeLists.txt", b"find_package(CUDAToolkit REQUIRED)\n"),
            ("native.cpp", b"#include <cuda_runtime_api.h>\n"),
            ("native.c", b"extern int cuInit(unsigned int flags);\n"),
            ("native.rs", HEADER + b"unsafe { cudaMalloc(pointer, size); }\n"),
            ("error.cpp", b"cudaError_t status;\n"),
            (
                "attribution.cpp",
                b"/* Copyright NVIDIA */ cudaError_t status;\n",
            ),
            (
                "continued.cpp",
                b"/* Attribution:\n * Copyright NVIDIA */ cudaError_t status;\n",
            ),
            (
                "copyright.cpp",
                b"void example() {\n copyright = cudaMalloc(pointer, size);\n}\n",
            ),
        ):
            with self.subTest(name=name):
                self.assertIn(CUDA, self.observe(name, content).flavor_signals)

    def test_cuda_source_and_header_suffixes_are_cpp_with_cuda_evidence(self):
        for suffix in (".cu", ".cuh", ".CU", ".CUH"):
            with self.subTest(suffix=suffix):
                entry = self.observe(
                    "kernel" + suffix, b"int identity(int value) { return value; }\n"
                )
                self.assertEqual(entry.classification, SourceFileClassification.SOURCE)
                self.assertEqual(entry.language, "cpp")
                self.assertIn(CUDA, entry.flavor_signals)

    def test_cuda_suffixes_preserve_existing_exclusion_classifications(self):
        for name, content, expected in (
            (
                "secret.cu",
                b"api_key='fixture_credential_12345';\n",
                SourceFileClassification.SENSITIVE,
            ),
            ("binary.cu", b"binary\0payload", SourceFileClassification.BINARY),
            (
                "generated.cuh",
                b"// @generated\nint identity(int value);\n",
                SourceFileClassification.GENERATED,
            ),
            ("test_kernel.cu", b"int test();\n", SourceFileClassification.TEST),
            (
                "large.cuh",
                b"int declaration;\n" * 140000,
                SourceFileClassification.LARGE,
            ),
        ):
            with self.subTest(name=name):
                self.assertEqual(self.observe(name, content).classification, expected)
