# WebAssembly Core parser and validator

Binary rules and opcode decoding are built into Zig; no JSON grammar file is
used.

```zig
const decoder = @import("decoder.zig");
const validator = @import("validator.zig");

var parsed = try decoder.parseModuleDetailed(allocator, wasm_bytes);
switch (parsed) {
    .invalid => |failure| {
        // failure.code and failure.offset locate a binary framing error.
        _ = failure;
    },
    .module => |*module| {
        defer module.deinit();
        const result = try validator.validate(allocator, module.sections, module.info);
        if (result.valid) {
            // module passed validation
        } else {
            // result.code, section_id, offset, and payload_offset locate it.
        }
    },
}
```

`decoder.zig` checks the module header, section IDs/order/uniqueness, custom
section names, section boundaries, and function/code counts. `validator.zig`
parses the core sections and validates type/index spaces, imports/exports,
start functions, locals, operand-stack types, and the structured control stack.
It includes the Core 3.0 instruction families: scalar numeric, references and
typed function references, GC struct/array types and operators, tail calls,
bulk memory/table, SIMD and relaxed SIMD, classic shared-memory atomics,
multi-memory/memory64/table64, extended integer constant expressions, and
exception tags with `try_table`. The custom GC-descriptor extension is also
parsed and checked for paired `descriptor`/`describes` type declarations and
its struct/ref cast instructions.

`parseModule` returns a vector of section structures with zero-copy payload
slices, plus `ModuleInfo` (binary version, byte length, section mask, custom
section count, function count, and code-body count). `parseModuleDetailed`
reports malformed framing with an error code and byte offset. Keep the source
byte slice alive for as long as the module's sections are used. On semantic
failure, `validate` returns `valid = false` with an error code, section ID,
section offset, and payload offset; on success it returns `valid = true`.

WebAssembly has no built-in string value type: an `i32` is an integer, not a
string, `f32`, or reference. Strings are usually encoded in linear memory or
passed using host/reference conventions.

## Implementation limits and out-of-scope proposals

The validator has implementation limits (1,000 parameters/results, 50,000
locals, 4,096 operand values, and 1,024 nested control frames). Features outside
the Core 3.0 feature set are rejected, including shared-everything threads,
stack switching/continuations, custom page sizes, and wide arithmetic. Legacy
exception opcodes are also rejected; Core 3.0 uses the standard tag/`try_table`
form.

Core 3.0 still uses binary-format version `1` in the module header.

Run tests from the repository root:

```sh
zig test src/wasm/decoder_test.zig
zig test src/wasm/test_validator.zig
```
