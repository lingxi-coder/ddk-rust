#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Pack a YOLO26 TFLite head as boxes and scores plus integer class IDs."""

import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def compact_head(model):
    if len(model["subgraphs"]) != 1 or model.get("signature_defs"):
        raise ValueError("expected a single YOLO26 detection graph without signatures")
    graph = model["subgraphs"][0]
    tensors = graph["tensors"]
    operators = graph["operators"]
    codes = model["operator_codes"]
    buffers = model["buffers"]
    head = operators[-1]
    if (codes[head["opcode_index"]].get("builtin_code") != "CONCATENATION"
            or head["outputs"] != graph["outputs"] or len(head["outputs"]) != 1
            or head.get("builtin_options") != {"axis": 1}
            or len(head["inputs"]) != 3):
        raise ValueError("expected the final axis-1 concat of xy, wh, and 80 scores")

    centers, sizes, scores = head["inputs"]
    output, = head["outputs"]
    batch, classes, anchors = tensors[scores]["shape"]
    for index, expected in ((centers, [batch, 2, anchors]), (sizes, [batch, 2, anchors]),
                            (scores, [batch, 80, anchors]), (output, [batch, 84, anchors])):
        tensor = tensors[index]
        if (tensor["shape"] != expected or tensor.get("type", "FLOAT32") != "FLOAT32"
                or tensor.get("shape_signature")):
            raise ValueError("expected static float32 YOLO26 box and class planes")
    if batch < 1 or anchors < 1 or classes != 80:
        raise ValueError("invalid YOLO26 score dimensions")

    def tensor(name, shape, dtype="FLOAT32", data=None):
        buffer = 0
        if data is not None:
            buffer = len(buffers)
            buffers.append({"data": list(struct.pack(f"<{len(data)}i", *data))})
        index = len(tensors)
        tensors.append({"name": name, "shape": shape, "type": dtype,
                        "has_rank": True, "buffer": buffer})
        return index

    def operation(code, legacy_code, inputs, result, options_type, options):
        for index, entry in enumerate(codes):
            if entry.get("builtin_code") == code and entry.get("version", 1) == 1:
                break
        else:
            index = len(codes)
            codes.append({"builtin_code": code, "deprecated_builtin_code": legacy_code})
        operators.append({"opcode_index": index, "inputs": inputs, "outputs": [result],
                          "builtin_options_type": options_type, "builtin_options": options})

    operators.pop()
    axis = tensor("class_axis", [1], "INT32", [1])
    best_score = tensor("best_score", [batch, 1, anchors])
    class_index = tensor("class_index", [batch, anchors], "INT32")
    operation("REDUCE_MAX", 82, [scores, axis], best_score, "ReducerOptions",
              {"keep_dims": True})
    operation("ARG_MAX", 56, [scores, axis], class_index, "ArgMaxOptions",
              {"output_type": "INT32"})
    operation("CONCATENATION", 2, [centers, sizes, best_score], output,
              "ConcatenationOptions", {"axis": 1})
    tensors[output]["shape"] = [batch, 5, anchors]
    graph["outputs"] = [output, class_index]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--schema", type=Path, required=True, help="LiteRT schema.fbs")
    parser.add_argument("--flatc", default="flatc", help="FlatBuffers compiler executable")
    args = parser.parse_args()
    if args.model.resolve() == args.output.resolve():
        parser.error("choose a different output path to preserve the portable model")

    with tempfile.TemporaryDirectory(prefix="yolo26-head-") as tmp:
        staging = Path(tmp)
        subprocess.run([args.flatc, "--json", "--strict-json", "-o", tmp, args.schema,
                        "--", args.model], check=True)
        model = json.loads((staging / args.model.with_suffix(".json").name).read_text())
        compact_head(model)
        compact_json = staging / "compact.json"
        with compact_json.open("w") as stream:
            json.dump(model, stream, separators=(",", ":"))
        subprocess.run([args.flatc, "--binary", "-o", tmp, args.schema, compact_json],
                       check=True)
        shutil.copyfile(staging / "compact.tflite", args.output)


if __name__ == "__main__":
    main()
