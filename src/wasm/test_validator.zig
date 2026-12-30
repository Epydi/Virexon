//! Tests for semantic validation of a decoded WebAssembly section vector.
//! The binary lexer (`decoder.zig`) turns module bytes into sections; `validate` checks them.
const std = @import("std");
const wasm = @import("decoder.zig");
const validator = @import("validator.zig");

const validate = validator.validate;
const validateBytes = validator.validateBytes;

const ZeroVector = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

test "validator rejects an i32 returned as f32" {
    const invalid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7d" ++ // () -> f32
        "\x03\x02\x01\x00" ++
        "\x0a\x06\x01\x04\x00\x41\x2a\x0b";
    try std.testing.expectError(error.TypeMismatch, validateBytes(std.testing.allocator, invalid));
}

test "validator accepts correctly typed scalar function" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++ // () -> i32
        "\x03\x02\x01\x00" ++
        "\x0a\x06\x01\x04\x00\x41\x2a\x0b";
    try validateBytes(std.testing.allocator, valid);
}

test "validate accepts parsed section vector and module summary" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x06\x01\x04\x00\x41\x2a\x0b";
    var module = try wasm.parseModule(std.testing.allocator, valid);
    defer module.deinit();
    const result = try validate(std.testing.allocator, module.sections, module.info);
    try std.testing.expect(result.valid);
}

test "validate reports the failing section ID and module offset" {
    const invalid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7d" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x06\x01\x04\x00\x41\x2a\x0b";
    var module = try wasm.parseModule(std.testing.allocator, invalid);
    defer module.deinit();
    const result = try validate(std.testing.allocator, module.sections, module.info);
    try std.testing.expect(!result.valid);
    try std.testing.expectEqual(@as(?u8, 10), result.section_id);
    try std.testing.expectEqual(@as(?usize, module.sections[2].offset), result.offset);
    try std.testing.expectEqualStrings("TypeMismatch", @errorName(result.code.?));
}

test "validator rejects a local with the wrong Wasm type" {
    const invalid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++ // () -> i32
        "\x03\x02\x01\x00" ++
        "\x0a\x08\x01\x06\x01\x01\x7e\x20\x00\x0b"; // local.get i64
    try std.testing.expectError(error.TypeMismatch, validateBytes(std.testing.allocator, invalid));
}

test "i32 cannot be substituted for a reference value" {
    // A funcref is a reference, not a string or an i32 integer.
    const invalid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x08\x01\x06\x01\x01\x70\x20\x00\x0b";
    try std.testing.expectError(error.TypeMismatch, validateBytes(std.testing.allocator, invalid));
}

test "validator checks typed blocks and if-else result types" {
    const block_result = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x09\x01\x07\x00\x02\x7f\x41\x2a\x0b\x0b";
    try validateBytes(std.testing.allocator, block_result);

    const if_else = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x0e\x01\x0c\x00\x41\x01\x04\x7f\x41\x02\x05\x41\x03\x0b\x0b";
    try validateBytes(std.testing.allocator, if_else);
}

test "validator rejects branch depth outside the control stack" {
    const invalid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x04\x01\x60\x00\x00" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x08\x01\x06\x00\x02\x40\x0c\x02\x0b";
    try std.testing.expectError(error.InvalidSectionPayload, validateBytes(std.testing.allocator, invalid));
}

test "validator checks globals and memory operand types" {
    const global_get = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x06\x06\x01\x7f\x01\x41\x07\x0b" ++
        "\x0a\x06\x01\x04\x00\x23\x00\x0b";
    try validateBytes(std.testing.allocator, global_get);

    const memory_load = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x05\x03\x01\x00\x01" ++
        "\x0a\x09\x01\x07\x00\x41\x00\x28\x02\x00\x0b";
    try validateBytes(std.testing.allocator, memory_load);
}

test "validator rejects writes to immutable globals" {
    const invalid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x04\x01\x60\x00\x00" ++
        "\x03\x02\x01\x00" ++
        "\x06\x06\x01\x7f\x00\x41\x07\x0b" ++
        "\x0a\x08\x01\x06\x00\x41\x01\x24\x00\x0b";
    try std.testing.expectError(error.ImmutableGlobal, validateBytes(std.testing.allocator, invalid));
}

test "validator resolves imported function indexes and checks exports" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++ // () -> i32
        "\x02\x07\x01\x01m\x01f\x00\x00" ++ // import function m.f
        "\x03\x02\x01\x00" ++ // one local function
        "\x07\x05\x01\x01e\x00\x01" ++ // export local function index 1
        "\x0a\x06\x01\x04\x00\x10\x00\x0b"; // calls imported function 0
    try validateBytes(std.testing.allocator, valid);
}

test "validator rejects out-of-range exports and invalid start signatures" {
    const bad_export = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x04\x01\x60\x00\x00" ++
        "\x07\x05\x01\x01e\x00\x00";
    try std.testing.expectError(error.InvalidExport, validateBytes(std.testing.allocator, bad_export));

    const bad_start = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x08\x01\x00" ++
        "\x0a\x06\x01\x04\x00\x41\x01\x0b";
    try std.testing.expectError(error.InvalidStartFunction, validateBytes(std.testing.allocator, bad_start));
}

test "validator type-checks indirect calls and table references" {
    const indirect_call = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x04\x04\x01\x70\x00\x01" ++
        "\x0a\x09\x01\x07\x00\x41\x00\x11\x00\x00\x0b";
    try validateBytes(std.testing.allocator, indirect_call);

    const table_get = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x70" ++
        "\x03\x02\x01\x00" ++
        "\x04\x04\x01\x70\x00\x01" ++
        "\x0a\x08\x01\x06\x00\x41\x00\x25\x00\x0b";
    try validateBytes(std.testing.allocator, table_get);
}

test "validator checks element segment table and function indexes" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x04\x01\x60\x00\x00" ++
        "\x03\x02\x01\x00" ++
        "\x04\x04\x01\x70\x00\x01" ++
        "\x09\x08\x01\x00\x41\x00\x0b\x00\x01\x00" ++
        "\x0a\x04\x01\x02\x00\x0b";
    try validateBytes(std.testing.allocator, valid);
}

test "validator checks bulk memory indexes and declared data counts" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x04\x01\x60\x00\x00" ++
        "\x03\x02\x01\x00" ++
        "\x05\x03\x01\x00\x01" ++
        "\x0c\x01\x01" ++ // one data segment declared before code
        "\x0a\x0e\x01\x0c\x00\x41\x00\x41\x00\x41\x00\xfc\x08\x00\x00\x0b" ++
        "\x0b\x03\x01\x01\x00"; // passive, empty data segment
    try validateBytes(std.testing.allocator, valid);

    const mismatch = "\x00asm\x01\x00\x00\x00" ++
        "\x0c\x01\x02\x0b\x01\x00";
    var parsed = try wasm.parseModule(std.testing.allocator, mismatch);
    defer parsed.deinit();
    const mismatch_result = try validate(std.testing.allocator, parsed.sections, parsed.info);
    try std.testing.expect(!mismatch_result.valid);
    try std.testing.expectEqualStrings("InvalidDataSegment", @errorName(mismatch_result.code.?));
    try std.testing.expectEqual(@as(?u8, 12), mismatch_result.section_id);
}

test "validator checks SIMD vectors and lane immediates" {
    const vector_const = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7b" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x16\x01\x14\x00\xfd\x0c" ++ ZeroVector ++ "\x0b";
    try validateBytes(std.testing.allocator, vector_const);

    const bad_lane = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x19\x01\x17\x00\xfd\x0c" ++ ZeroVector ++ "\xfd\x15\x10\x0b";
    try std.testing.expectError(error.InvalidSectionPayload, validateBytes(std.testing.allocator, bad_lane));
}

test "validator enforces shared-memory and alignment rules for atomics" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x05\x04\x01\x03\x01\x01" ++ // shared memory with a maximum
        "\x0a\x0a\x01\x08\x00\x41\x00\xfe\x10\x02\x00\x0b";
    try validateBytes(std.testing.allocator, valid);

    const unshared = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x05\x03\x01\x00\x01" ++
        "\x0a\x0a\x01\x08\x00\x41\x00\xfe\x10\x02\x00\x0b";
    try std.testing.expectError(error.AtomicRequiresSharedMemory, validateBytes(std.testing.allocator, unshared));
}

test "validator checks exception tags and try_table catch labels" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x09\x02\x60\x00\x01\x7f\x60\x01\x7f\x00" ++
        "\x03\x02\x01\x00" ++
        "\x0d\x03\x01\x00\x01" ++
        "\x0a\x11\x01\x0f\x00\x02\x7f\x1f\x40\x01\x00\x00\x00\x01\x0b\x41\x01\x0b\x0b";
    try validateBytes(std.testing.allocator, valid);
}

test "validator parses GC struct types and checks field operations" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x0b\x02\x4e\x01\x5f\x01\x7f\x00\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x01" ++
        "\x0a\x0d\x01\x0b\x00\x41\x2a\xfb\x00\x00\xfb\x02\x00\x00\x0b";
    try validateBytes(std.testing.allocator, valid);
}

test "validator allows nullable concrete refs where GC field access permits null traps" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x0d\x02\x4e\x01\x5f\x01\x7f\x00\x60\x01\x63\x00\x01\x7f" ++
        "\x03\x02\x01\x01" ++
        "\x0a\x0a\x01\x08\x00\x20\x00\xfb\x02\x00\x00\x0b";
    try validateBytes(std.testing.allocator, valid);
}

test "validator checks GC array element typing" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x0a\x02\x4e\x01\x5e\x7f\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x01" ++
        "\x0a\x10\x01\x0e\x00\x41\x07\x41\x01\xfb\x06\x00\x41\x00\xfb\x0b\x00\x0b";
    try validateBytes(std.testing.allocator, valid);
}

test "validator accepts non-null GC struct ref as nullable result type" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x0a\x02\x4e\x01\x5f\x00\x60\x00\x01\x63\x00" ++
        "\x03\x02\x01\x01" ++
        "\x0a\x07\x01\x05\x00\xfb\x01\x00\x0b";
    try validateBytes(std.testing.allocator, valid);
}

test "validator checks GC declared subtype relationships" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x0f\x03\x50\x00\x5f\x00\x4f\x01\x00\x5f\x00\x60\x00\x01\x63\x00" ++
        "\x03\x02\x01\x02" ++
        "\x0a\x07\x01\x05\x00\xfb\x01\x01\x0b";
    try validateBytes(std.testing.allocator, valid);
}

test "validator requires ref.func targets to be declared by an element segment" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x70" ++
        "\x03\x02\x01\x00" ++
        "\x09\x05\x01\x03\x00\x01\x00" ++
        "\x0a\x06\x01\x04\x00\xd2\x00\x0b";
    try validateBytes(std.testing.allocator, valid);

    const undeclared = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x70" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x06\x01\x04\x00\xd2\x00\x0b";
    try std.testing.expectError(error.UndeclaredFunctionReference, validateBytes(std.testing.allocator, undeclared));
}

test "validator checks extended constant expression stack types" {
    const valid = "\x00asm\x01\x00\x00\x00\x06\x09\x01\x7f\x00\x41\x02\x41\x03\x6a\x0b";
    try validateBytes(std.testing.allocator, valid);

    const invalid = "\x00asm\x01\x00\x00\x00\x06\x09\x01\x7f\x00\x41\x02\x42\x03\x6a\x0b";
    try std.testing.expectError(error.TypeMismatch, validateBytes(std.testing.allocator, invalid));
}

test "validator accepts multi-value signatures wider than legacy fixed arrays" {
    var module = std.ArrayList(u8).empty;
    defer module.deinit(std.testing.allocator);
    try module.appendSlice(std.testing.allocator, "\x00asm\x01\x00\x00\x00");
    try module.appendSlice(std.testing.allocator, "\x01\x45\x01\x60\x41"); // type section, one function type, 65 params
    for (0..65) |_| try module.append(std.testing.allocator, 0x7f);
    try module.append(std.testing.allocator, 0); // no results
    try module.appendSlice(std.testing.allocator, "\x03\x02\x01\x00\x0a\x04\x01\x02\x00\x0b");
    try validateBytes(std.testing.allocator, module.items);
}

test "validator rejects unsupported multiple GC supertypes" {
    const module = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x0f\x03\x50\x00\x5f\x00\x50\x00\x5f\x00\x4f\x02\x00\x01\x5f\x00";
    try std.testing.expectError(error.InvalidFunctionType, validateBytes(std.testing.allocator, module));
}

test "validator checks memory64 and multi-memory address types" {
    const memory64 = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x05\x03\x01\x04\x01" ++
        "\x0a\x09\x01\x07\x00\x42\x00\x28\x02\x00\x0b";
    try validateBytes(std.testing.allocator, memory64);

    const multi_memory = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x05\x05\x02\x00\x01\x00\x01" ++
        "\x0a\x0a\x01\x08\x00\x41\x00\x28\x40\x01\x00\x0b";
    try validateBytes(std.testing.allocator, multi_memory);
}

test "validator checks table64 index types" {
    const module = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x70" ++
        "\x03\x02\x01\x00" ++
        "\x04\x04\x01\x70\x04\x01" ++
        "\x0a\x08\x01\x06\x00\x42\x00\x25\x00\x0b";
    try validateBytes(std.testing.allocator, module);

    const table64_element = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x04\x01\x60\x00\x00" ++
        "\x03\x02\x01\x00" ++
        "\x04\x04\x01\x70\x04\x01" ++
        "\x09\x08\x01\x00\x42\x00\x0b\x00\x01\x00" ++
        "\x0a\x04\x01\x02\x00\x0b";
    try validateBytes(std.testing.allocator, table64_element);
}

test "validator checks explicit table initialization expressions" {
    const initialized = "\x00asm\x01\x00\x00\x00\x04\x09\x01\x40\x00\x70\x00\x01\xd0\x70\x0b";
    try validateBytes(std.testing.allocator, initialized);

    const missing_init = "\x00asm\x01\x00\x00\x00\x04\x05\x01\x64\x70\x00\x01";
    try std.testing.expectError(error.TypeMismatch, validateBytes(std.testing.allocator, missing_init));
}

test "validator checks GC array initialization from data and element segments" {
    const from_data = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x09\x02\x4e\x01\x5e\x78\x01\x60\x00\x00" ++
        "\x03\x02\x01\x01" ++
        "\x0c\x01\x01" ++
        "\x0a\x13\x01\x11\x00\x41\x01\xfb\x07\x00\x41\x00\x41\x00\x41\x00\xfb\x12\x00\x00\x0b" ++
        "\x0b\x04\x01\x01\x01\x2a";
    try validateBytes(std.testing.allocator, from_data);

    const from_element = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x09\x02\x4e\x01\x5e\x70\x01\x60\x00\x00" ++
        "\x03\x02\x01\x01" ++
        "\x09\x07\x01\x05\x70\x01\xd2\x00\x0b" ++
        "\x0a\x13\x01\x11\x00\x41\x01\xfb\x07\x00\x41\x00\x41\x00\x41\x00\xfb\x13\x00\x00\x0b";
    try validateBytes(std.testing.allocator, from_element);
}

test "validator parses paired GC descriptor type declarations" {
    const module = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x0b\x01\x4e\x02\x4d\x01\x5f\x00\x4c\x00\x5f\x00";
    try validateBytes(std.testing.allocator, module);

    const unpaired = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x0d\x01\x4e\x03\x4d\x02\x5f\x00\x4c\x00\x5f\x00\x5f\x00";
    try std.testing.expectError(error.InvalidDescriptor, validateBytes(std.testing.allocator, unpaired));
}

test "validator checks struct.new_desc descriptor operand and exact result" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x10\x01\x4e\x03\x4d\x01\x5f\x00\x4c\x00\x5f\x00\x60\x00\x01\x63\x00" ++
        "\x03\x02\x01\x02" ++
        "\x0a\x0a\x01\x08\x00\xd0\x62\x01\xfb\x20\x00\x0b";
    try validateBytes(std.testing.allocator, valid);

    const missing_descriptor = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x06\x02\x5f\x00\x60\x00\x00" ++
        "\x03\x02\x01\x01" ++
        "\x0a\x07\x01\x05\x00\xfb\x20\x00\x0b";
    try std.testing.expectError(error.InvalidDescriptor, validateBytes(std.testing.allocator, missing_descriptor));
}

test "validator checks ref.get_desc and descriptor equality casts" {
    const get_descriptor = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x10\x01\x4e\x03\x4d\x01\x5f\x00\x4c\x00\x5f\x00\x60\x00\x01\x63\x01" ++
        "\x03\x02\x01\x02" ++
        "\x0a\x09\x01\x07\x00\xd0\x00\xfb\x22\x00\x0b";
    try validateBytes(std.testing.allocator, get_descriptor);

    const cast_descriptor = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x10\x01\x4e\x03\x4d\x01\x5f\x00\x4c\x00\x5f\x00\x60\x00\x01\x64\x00" ++
        "\x03\x02\x01\x02" ++
        "\x0a\x0d\x01\x0b\x00\xd0\x6e\xd0\x62\x01\xfb\x23\x62\x00\x0b";
    try validateBytes(std.testing.allocator, cast_descriptor);
}

test "validator does not let unreachable inside a block consume the outer stack" {
    // The drop after unreachable belongs to the block. The outer i32 is dropped later.
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x04\x01\x60\x00\x00" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x0c\x01\x0a\x00\x41\x07\x02\x40\x00\x1a\x0b\x1a\x0b";
    var module = try wasm.parseModule(std.testing.allocator, valid);
    defer module.deinit();
    const result = try validate(std.testing.allocator, module.sections, module.info);
    try std.testing.expect(result.valid);
}

test "validator accepts untyped select on numeric operands" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x0b\x01\x09\x00\x41\x01\x41\x02\x41\x00\x1b\x0b";
    try validateBytes(std.testing.allocator, valid);
}

test "validator rejects untyped select on reference operands" {
    const invalid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x70" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x0b\x01\x09\x00\xd0\x70\xd0\x70\x41\x00\x1b\x0b";
    try std.testing.expectError(error.TypeMismatch, validateBytes(std.testing.allocator, invalid));
}

test "validator accepts packed struct and array reads of either width" {
    const struct_get_s = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x09\x02\x5f\x01\x77\x00\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x01" ++
        "\x0a\x0a\x01\x08\x00\xd0\x00\xfb\x03\x00\x00\x0b";
    try validateBytes(std.testing.allocator, struct_get_s);

    const array_get_s = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x08\x02\x5e\x77\x00\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x01" ++
        "\x0a\x0b\x01\x09\x00\xd0\x00\x41\x00\xfb\x0c\x00\x0b";
    try validateBytes(std.testing.allocator, array_get_s);
}

test "validator accepts SIMD and GC constant expressions" {
    const vector_global = "\x00asm\x01\x00\x00\x00" ++
        "\x06\x16\x01\x7b\x00\xfd\x0c" ++ ZeroVector ++ "\x0b";
    try validateBytes(std.testing.allocator, vector_global);

    const i31_global = "\x00asm\x01\x00\x00\x00" ++
        "\x06\x08\x01\x6c\x00\x41\x01\xfb\x1c\x0b";
    try validateBytes(std.testing.allocator, i31_global);
}

test "validator lets a global initializer read a previous defined global" {
    const module = "\x00asm\x01\x00\x00\x00" ++
        "\x06\x0b\x02\x7f\x00\x41\x01\x0b\x7f\x00\x23\x00\x0b";
    try validateBytes(std.testing.allocator, module);
}

test "validator accepts a non-null function reference as a nullable global" {
    const module = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x04\x01\x60\x00\x00" ++
        "\x03\x02\x01\x00" ++
        "\x06\x06\x01\x70\x00\xd2\x00\x0b" ++
        "\x09\x05\x01\x03\x00\x01\x00" ++
        "\x0a\x04\x01\x02\x00\x0b";
    try validateBytes(std.testing.allocator, module);
}

test "validator fills missing results from the polymorphic unreachable stack" {
    const module = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x06\x01\x60\x00\x02\x7f\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x07\x01\x05\x00\x00\x41\x01\x0b";
    try validateBytes(std.testing.allocator, module);
}

test "validator rejects memarg flags with unused high bits" {
    const invalid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x7f" ++
        "\x03\x02\x01\x00" ++
        "\x05\x03\x01\x00\x01" ++
        "\x0a\x0b\x01\x09\x00\x41\x00\x28\xc0\x01\x00\x00\x0b";
    try std.testing.expectError(error.InvalidSectionPayload, validateBytes(std.testing.allocator, invalid));
}

test "validator requires call_ref to receive the declared function reference type" {
    const invalid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x0a\x02\x60\x00\x01\x7f\x60\x01\x70\x01\x7f" ++
        "\x03\x02\x01\x01" ++
        "\x0a\x08\x01\x06\x00\xd0\x70\x14\x00\x0b";
    try std.testing.expectError(error.TypeMismatch, validateBytes(std.testing.allocator, invalid));
}

test "validator checks ref.cast heap immediates and hierarchy" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x08\x02\x5f\x00\x60\x00\x01\x63\x00" ++
        "\x03\x02\x01\x01" ++
        "\x0a\x09\x01\x07\x00\xd0\x6e\xfb\x17\x00\x0b";
    try validateBytes(std.testing.allocator, valid);

    const invalid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x05\x01\x60\x00\x01\x70" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x09\x01\x07\x00\xd0\x6d\xfb\x16\x70\x0b";
    try std.testing.expectError(error.TypeMismatch, validateBytes(std.testing.allocator, invalid));
}

test "validator rejects a read of an uninitialized non-defaultable local" {
    const invalid = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x06\x01\x60\x00\x01\x64\x69" ++
        "\x03\x02\x01\x00" ++
        "\x0a\x09\x01\x07\x01\x01\x64\x69\x20\x00\x0b";
    try std.testing.expectError(error.InvalidLocalIndex, validateBytes(std.testing.allocator, invalid));
}

test "validator accepts tail-call results that are subtypes of the caller results" {
    const module = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x0a\x02\x60\x00\x01\x64\x6c\x60\x00\x01\x6c" ++
        "\x03\x03\x02\x00\x01" ++
        "\x0a\x0d\x02\x06\x00\x41\x00\xfb\x1c\x0b\x04\x00\x12\x00\x0b";
    try validateBytes(std.testing.allocator, module);
}

test "validator checks descriptor-aware conditional branch casts" {
    const module = "\x00asm\x01\x00\x00\x00" ++
        "\x01\x0f\x01\x4e\x03\x4d\x01\x5f\x00\x4c\x00\x5f\x00\x60\x00\x01\x6e" ++
        "\x03\x02\x01\x02" ++
        "\x0a\x12\x01\x10\x00\x02\x6e\xd0\x6e\xd0\x62\x01\xfb\x25\x01\x00\x6e\x00\x0b\x0b";
    try validateBytes(std.testing.allocator, module);
}
