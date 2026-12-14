#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Prepare the pinned PP-OCRv5 LiteRT models for MediaPipe's NHWC tensors."""

import argparse
import hashlib
from pathlib import Path
import shutil

import flatbuffers
import numpy as np
from ai_edge_litert import schema_py_generated as fb


DETECTOR = "ppocr_det_fp16.tflite"
RECOGNIZER = "ppocr_rec_fp32.tflite"
DICTIONARY = "ppocrv5_dict.txt"
CHECKSUMS = {
    DETECTOR: "b635b1d7f0e171a19beda7e8f386a62d4f0a3a1c46ed42a09603a902f2059ccc",
    RECOGNIZER: "d042c452edd0c4c7f6737070b111926a6dfc9b1e6a139e13e50ad06e9e92b45d",
    DICTIONARY: "d1979e9f794c464c0d2e0b70a7fe14dd978e9dc644c0e71f14158cdf8342af1b",
}


def opcode(model, op):
    entry = model.operatorCodes[op.opcodeIndex]
    return max(entry.builtinCode, entry.deprecatedBuiltinCode)


def add_tensor(model, graph, name, shape, dtype=fb.TensorType.FLOAT32, data=None):
    tensor = fb.TensorT()
    tensor.name = name
    tensor.shape = np.asarray(shape, dtype=np.int32)
    tensor.hasRank = True
    tensor.type = dtype
    if data is not None:
        buffer = fb.BufferT()
        buffer.data = np.frombuffer(data.tobytes(), dtype=np.uint8)
        tensor.buffer = len(model.buffers)
        model.buffers.append(buffer)
    graph.tensors.append(tensor)
    return len(graph.tensors) - 1


def make_op(model, code, inputs, output, options_type, options):
    entry = fb.OperatorCodeT()
    entry.builtinCode = code
    entry.deprecatedBuiltinCode = code
    op = fb.OperatorT()
    op.opcodeIndex = len(model.operatorCodes)
    model.operatorCodes.append(entry)
    op.inputs = np.asarray(inputs, dtype=np.int32)
    op.outputs = np.asarray([output], dtype=np.int32)
    op.builtinOptionsType = options_type
    op.builtinOptions = options
    return op


def expand_half_weights(model, graph):
    operations = []
    replaced_buffers = set()
    for op in graph.operators:
        if opcode(model, op) == fb.BuiltinOperator.DEQUANTIZE:
            source = graph.tensors[op.inputs[0]]
            if source.type == fb.TensorType.FLOAT16:
                target = graph.tensors[op.outputs[0]]
                weights = model.buffers[source.buffer].data
                buffer = fb.BufferT()
                buffer.data = np.frombuffer(weights, dtype="<f2").astype("<f4").view(np.uint8)
                replaced_buffers.add(source.buffer)
                target.buffer = len(model.buffers)
                model.buffers.append(buffer)
                continue
        operations.append(op)
    graph.operators = operations
    live_tensors = set(graph.inputs) | set(graph.outputs)
    for op in operations:
        live_tensors.update(index for index in op.inputs if index >= 0)
        live_tensors.update(op.outputs)
    live_buffers = {graph.tensors[index].buffer for index in live_tensors}
    for unused in replaced_buffers - live_buffers:
        model.buffers[unused].data = None


def convert(source, destination, *, detector):
    data = source.read_bytes()
    model = fb.ModelT.InitFromObj(fb.Model.GetRootAsModel(data, 0))
    # Some exported weights sit after the FlatBuffer. Repacking changes their
    # offsets, so move them into the new FlatBuffer before rewriting the graph.
    for buffer in model.buffers:
        if buffer.size:
            end = buffer.offset + buffer.size
            if buffer.offset <= 1 or end > len(data):
                raise ValueError(f"invalid external buffer in {source.name}")
            buffer.data = np.frombuffer(data, dtype=np.uint8,
                                        count=buffer.size, offset=buffer.offset)
            buffer.offset = 0
            buffer.size = 0
    (graph,) = model.subgraphs
    (input_id,) = graph.inputs
    (output_id,) = graph.outputs
    transpose = graph.operators.pop(0)
    transposed, = transpose.outputs
    perm = model.buffers[graph.tensors[transpose.inputs[1]].buffer].data
    expected = [1, 640, 640, 3] if detector else [1, 48, 320, 3]
    if (opcode(model, transpose) != fb.BuiltinOperator.TRANSPOSE
            or transpose.inputs[0] != input_id
            or np.frombuffer(perm, dtype="<i4").tolist() != [0, 2, 3, 1]
            or graph.tensors[transposed].shape.tolist() != expected):
        raise ValueError(f"unexpected input layout in {source.name}")

    if detector:
        # The published detector's half-weight delegate path fails on CPU.
        # Store the same weights in float32 so XNNPACK can run the graph.
        expand_half_weights(model, graph)
        # Keep RGB normalization inside the model, where the delegate can run it.
        graph.tensors[input_id].shape = graph.tensors[transposed].shape.copy()
        graph.tensors[input_id].shapeSignature = None
        mean = add_tensor(model, graph, "rgb_mean", [3],
                          data=np.array([0.485, 0.456, 0.406], dtype="<f4"))
        scale = add_tensor(model, graph, "rgb_inv_std", [3],
                           data=1 / np.array([0.229, 0.224, 0.225], dtype="<f4"))
        centered = add_tensor(model, graph, "rgb_centered", expected)
        graph.operators[:0] = [
            make_op(model, fb.BuiltinOperator.SUB, [input_id, mean], centered,
                    fb.BuiltinOptions.SubOptions, fb.SubOptionsT()),
            make_op(model, fb.BuiltinOperator.MUL, [centered, scale], transposed,
                    fb.BuiltinOptions.MulOptions, fb.MulOptionsT()),
        ]
    else:
        graph.inputs = np.asarray([transposed], dtype=np.int32)
        batch, steps, classes = graph.tensors[output_id].shape.tolist()
        if batch != 1 or classes != 18385:
            raise ValueError(f"unexpected recognition output in {source.name}")
        axis = add_tensor(model, graph, "class_axis", [1], fb.TensorType.INT32,
                          np.asarray([2], dtype="<i4"))
        ids = add_tensor(model, graph, "token_ids", [1, steps], fb.TensorType.INT32)
        scores = add_tensor(model, graph, "token_scores", [1, steps])
        argmax = fb.ArgMaxOptionsT()
        argmax.outputType = fb.TensorType.INT32
        graph.operators.extend([
            make_op(model, fb.BuiltinOperator.ARG_MAX, [output_id, axis], ids,
                    fb.BuiltinOptions.ArgMaxOptions, argmax),
            make_op(model, fb.BuiltinOperator.REDUCE_MAX, [output_id, axis], scores,
                    fb.BuiltinOptions.ReducerOptions, fb.ReducerOptionsT()),
        ])
        graph.outputs = np.asarray([ids, scores], dtype=np.int32)

    # The original serving signature describes the exported NCHW interface.
    model.signatureDefs = None
    builder = flatbuffers.Builder(len(data) + 4096)
    builder.Finish(model.Pack(builder), file_identifier=b"TFL3")
    destination.write_bytes(builder.Output())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="directory with the pinned source assets")
    parser.add_argument("output", type=Path, help="directory for prepared models")
    args = parser.parse_args()

    for name, expected in CHECKSUMS.items():
        with (args.source / name).open("rb") as asset:
            if hashlib.file_digest(asset, "sha256").hexdigest() != expected:
                parser.error(f"SHA-256 mismatch for {name}")
    args.output.mkdir(parents=True, exist_ok=True)
    convert(args.source / DETECTOR, args.output / "ppocr_det_nhwc.tflite", detector=True)
    convert(args.source / RECOGNIZER, args.output / "ppocr_rec_nhwc.tflite", detector=False)
    dictionary = args.source / DICTIONARY
    if dictionary.resolve() != (args.output / DICTIONARY).resolve():
        shutil.copyfile(dictionary, args.output / DICTIONARY)


if __name__ == "__main__":
    main()
