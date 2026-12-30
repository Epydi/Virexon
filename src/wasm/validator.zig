//! Semantic validator for a WebAssembly section vector.
//! `decoder.zig` is the binary lexer: it reads a module and returns section
//! structures. `validate` then checks every section — types, imports, functions,
//! tables, memories, tags, globals, exports, start, elements, data count, code,
//! and data — including locals, calls, and the operand stack. Unsupported
//! proposals are rejected, never silently accepted as valid.
const std = @import("std");
const wasm = @import("decoder.zig");

pub const ValidationError = error{
    InvalidSectionPayload,
    InvalidFunctionType,
    InvalidTypeIndex,
    InvalidFieldIndex,
    InvalidDescriptor,
    InvalidLocalIndex,
    InvalidFunctionIndex,
    UndeclaredFunctionReference,
    InvalidGlobalIndex,
    InvalidMemoryIndex,
    InvalidTableIndex,
    ImmutableGlobal,
    InvalidLimits,
    AtomicRequiresSharedMemory,
    InvalidImport,
    InvalidExport,
    DuplicateExport,
    InvalidStartFunction,
    InvalidElementSegment,
    InvalidDataSegment,
    InvalidDataIndex,
    InvalidElementIndex,
    UnsupportedValueType,
    UnsupportedInstruction,
    UnsupportedFeature,
    TypeMismatch,
    StackUnderflow,
    StackOverflow,
    TooManyTypes,
    TooManyLocals,
    TooManyFunctions,
    TooManyMemories,
    TooManyTables,
    TooManyGlobals,
    TooManyTags,
    MissingEnd,
};

pub const Error = wasm.Error || ValidationError || error{OutOfMemory};

pub const ValidationResult = struct {
    valid: bool,
    code: ?Error = null,
    section_id: ?u8 = null,
    offset: ?usize = null,
    payload_offset: ?usize = null,
};

const ValidationLocation = struct { section_id: ?u8 = null, offset: ?usize = null, payload_offset: ?usize = null };

const AbstractHeapType = enum { func, external, any, eq, i31, structure, array, none, nofunc, noextern, exn, noexn };
const HeapType = union(enum) { abstract: AbstractHeapType, type_index: u32, exact_index: u32 };
const GcRefType = struct { nullable: bool, heap: HeapType };
const ValueType = union(enum) {
    v128,
    exnref,
    funcref,
    externref,
    i32,
    i64,
    f32,
    f64,
    gc_ref: GcRefType,
    bot,
};

const MaxTypeValues = 1000;
const MaxStackValues = 4096;
const MaxLocals = 50_000;
const MaxTypes = 1_000_000;
const MaxFunctions = 1_000_000;
const MaxImports = 1_000_000;
const MaxExports = 1_000_000;
const MaxGlobals = 1_000_000;
const MaxTags = 1_000_000;
const MaxTables = 100_000;
const MaxMemories = 100;
const MaxStructFields = 10_000;
const ZeroVector = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

const FuncType = struct {
    params: []const ValueType = &.{},
    results: []const ValueType = &.{},
};

const FieldType = struct { storage: StorageType, mutable: bool };
const StorageType = union(enum) { i8, i16, value: ValueType };
const CompositeType = union(enum) { function: FuncType, structure: []FieldType, array: FieldType };
const TypeDef = struct {
    composite: CompositeType,
    final: bool,
    supertypes: []const u32 = &.{},
    group: u32,
    shared: bool = false,
    descriptor_index: ?u32 = null,
    describes_index: ?u32 = null,
};

const ControlKind = enum { function, block, loop, if_then, if_else, try_table };

const ControlFrame = struct {
    kind: ControlKind,
    height: usize,
    init_height: usize = 0,
    signature: FuncType,
    types: []const TypeDef,
    unreachable_state: bool = false,
};

const GlobalType = struct { value_type: ValueType, mutable: bool };
const MemoryType = struct { address_type: ValueType, shared: bool };
const TableType = struct { element_type: ValueType, index_type: ValueType, shared: bool };
const MemoryArgument = struct { address_type: ValueType, shared: bool, index: u32, alignment: u32 };

const MaxControlDepth = 1024;

const Cursor = struct {
    bytes: []const u8,
    offset: usize = 0,

    fn byte(self: *Cursor) Error!u8 {
        if (self.offset >= self.bytes.len) return error.UnexpectedEnd;
        const value = self.bytes[self.offset];
        self.offset += 1;
        return value;
    }

    fn readU32(self: *Cursor) Error!u32 {
        var reader = wasm.Decoder{ .bytes = self.bytes, .offset = self.offset };
        const value = try reader.readU32();
        self.offset = reader.offset;
        return value;
    }

    fn readU64(self: *Cursor) Error!u64 {
        var result: u64 = 0;
        var shift: u7 = 0;
        for (0..10) |i| {
            const b = try self.byte();
            if (i == 9 and b & 0xfe != 0) return error.InvalidLeb128;
            result |= @as(u64, b & 0x7f) << @as(u6, @intCast(shift));
            if (b & 0x80 == 0) return result;
            shift += 7;
        }
        return error.InvalidLeb128;
    }

    fn signed(self: *Cursor, bits: u8) Error!i64 {
        const max_bytes: usize = (@as(usize, bits) + 6) / 7;
        var result: u64 = 0;
        var shift: u8 = 0;
        var last: u8 = 0;
        var terminated = false;
        for (0..max_bytes) |i| {
            const b = try self.byte();
            last = b;
            const payload = b & 0x7f;
            if (shift < 64) result |= @as(u64, payload) << @as(u6, @intCast(shift));
            const final_bits = bits - @as(u8, @intCast(i * 7));
            if (i + 1 == max_bytes and final_bits < 7) {
                const sign_bit = @as(u8, 1) << @as(u3, @intCast(final_bits - 1));
                const unused_mask = @as(u8, 0x7f) & ~(@as(u8, 0x7f) >> @as(u3, @intCast(7 - final_bits)));
                const sign = payload & sign_bit != 0;
                if ((!sign and payload & unused_mask != 0) or (sign and payload & unused_mask != unused_mask)) return error.InvalidLeb128;
            }
            shift += 7;
            if (b & 0x80 == 0) {
                terminated = true;
                break;
            }
        }
        if (!terminated) return error.InvalidLeb128;
        if (last & 0x40 != 0 and shift < 64) result |= (~@as(u64, 0)) << @as(u6, @intCast(shift));
        return @bitCast(result);
    }

    fn take(self: *Cursor, count: usize) Error![]const u8 {
        if (count > self.bytes.len - self.offset) return error.UnexpectedEnd;
        const result = self.bytes[self.offset .. self.offset + count];
        self.offset += count;
        return result;
    }
};

/// Checks every section in the vector produced by the binary lexer.
/// On invalid input it returns the error code and the start offset/ID of the
/// section that failed; success is `.valid`.
pub fn validate(allocator: std.mem.Allocator, sections: []const wasm.Section, info: wasm.ModuleInfo) Error!ValidationResult {
    wasm.validateSectionVector(sections, info) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        return .{ .valid = false, .code = err, .offset = 0 };
    };
    var location = ValidationLocation{};
    validateCore(allocator, sections, &location) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        return .{ .valid = false, .code = err, .section_id = location.section_id, .offset = location.offset, .payload_offset = location.payload_offset };
    };
    return .{ .valid = true };
}

/// Convenience entry point that performs both the binary read and validation.
pub fn validateBytes(allocator: std.mem.Allocator, bytes: []const u8) Error!void {
    var module = try wasm.parseModule(allocator, bytes);
    defer module.deinit();
    const result = try validate(allocator, module.sections, module.info);
    if (!result.valid) return result.code.?;
}

fn validateCore(allocator: std.mem.Allocator, sections: []const wasm.Section, location: *ValidationLocation) Error!void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var types: []TypeDef = &.{};
    var function_types = std.ArrayList(u32).empty;
    var memories = std.ArrayList(MemoryType).empty;
    var globals = std.ArrayList(GlobalType).empty;
    var imported_function_count: usize = 0;
    var defined_function_count: usize = 0;
    var tables = std.ArrayList(TableType).empty;
    var tag_types = std.ArrayList(u32).empty;
    var declared_functions: []bool = &.{};
    var pending_function_references = std.ArrayList(u32).empty;
    var declared_data_count: ?u32 = null;
    var data_count_location: ?ValidationLocation = null;
    var actual_data_count: u32 = 0;
    var element_types: []ValueType = &.{};
    for (sections) |section| {
        location.* = .{ .section_id = section.id, .offset = section.offset, .payload_offset = section.payload_offset };
        switch (section.id) {
            0 => {}, // Custom section names are checked while the lexer frames the module.
            1 => types = try parseTypes(a, section.payload),
            2 => try parseImports(a, section.payload, types, &function_types, &imported_function_count, &memories, &globals, &tables, &tag_types),
            3 => {
                const local_function_types = try parseFunctionTypes(a, section.payload, types);
                defined_function_count = local_function_types.len;
                for (local_function_types) |index| try function_types.append(a, index);
                declared_functions = try a.alloc(bool, function_types.items.len);
                @memset(declared_functions, false);
            },
            4 => {
                const parsed_tables = try parseTables(a, section.payload, types, globals.items, function_types.items, &pending_function_references);
                for (parsed_tables) |table| try tables.append(a, table);
            },
            5 => {
                const parsed_memories = try parseMemories(a, section.payload);
                for (parsed_memories) |memory| try memories.append(a, memory);
            },
            6 => {
                const parsed_globals = try parseGlobals(a, section.payload, types, globals.items, function_types.items, &pending_function_references);
                for (parsed_globals) |global| try globals.append(a, global);
            },
            7 => try validateExports(a, section.payload, function_types.items.len, tables.items.len, memories.items.len, globals.items.len, tag_types.items.len),
            8 => try validateStart(section.payload, function_types.items, types),
            9 => {
                if (declared_functions.len != function_types.items.len) {
                    declared_functions = try a.alloc(bool, function_types.items.len);
                    @memset(declared_functions, false);
                }
                element_types = try validateElements(a, section.payload, types, tables.items, globals.items, function_types.items, &pending_function_references, declared_functions);
            },
            10 => try validateCode(a, section.payload, types, function_types.items, imported_function_count, defined_function_count, memories.items, globals.items, tables.items, element_types, declared_data_count, tag_types.items, declared_functions),
            11 => actual_data_count = try validateDataSegments(a, section.payload, types, memories.items, globals.items, function_types.items, &pending_function_references),
            12 => {
                declared_data_count = try readSectionU32(section.payload);
                data_count_location = location.*;
            },
            13 => {
                const defined_tags = try parseTags(a, section.payload, types);
                for (defined_tags) |index| try tag_types.append(a, index);
            },
            else => return error.UnknownSection,
        }
        if (function_types.items.len > MaxFunctions) return error.TooManyFunctions;
        if (memories.items.len > MaxMemories) return error.TooManyMemories;
        if (tables.items.len > MaxTables) return error.TooManyTables;
        if (globals.items.len > MaxGlobals) return error.TooManyGlobals;
        if (tag_types.items.len > MaxTags) return error.TooManyTags;
    }
    if (declared_data_count) |expected| {
        if (expected != actual_data_count) {
            if (data_count_location) |saved| location.* = saved;
            return error.InvalidDataSegment;
        }
    }
    for (pending_function_references.items) |index| {
        if (index >= declared_functions.len or !declared_functions[index]) return error.UndeclaredFunctionReference;
    }
}

fn parseTypes(allocator: std.mem.Allocator, payload: []const u8) Error![]TypeDef {
    var cursor = Cursor{ .bytes = payload };
    const group_count = try cursor.readU32();
    if (group_count > MaxTypes) return error.TooManyTypes;
    var types = std.ArrayList(TypeDef).empty;
    for (0..group_count) |group_index| {
        if (cursor.offset < payload.len and payload[cursor.offset] == 0x4e) {
            _ = try cursor.byte();
            const recursive_count = try cursor.readU32();
            if (recursive_count == 0 or recursive_count > MaxTypes or recursive_count > MaxTypes - types.items.len) return error.InvalidFunctionType;
            for (0..recursive_count) |_| try types.append(allocator, try readSubType(allocator, &cursor, @intCast(group_index)));
        } else {
            if (types.items.len >= MaxTypes) return error.TooManyTypes;
            try types.append(allocator, try readSubType(allocator, &cursor, @intCast(group_index)));
        }
    }
    if (cursor.offset != payload.len) return error.InvalidSectionPayload;
    for (types.items, 0..) |ty, index| {
        for (ty.supertypes) |supertype| {
            if (supertype >= index) return error.InvalidFunctionType;
            if (types.items[supertype].final) return error.InvalidFunctionType;
            if (types.items[supertype].group > ty.group) return error.InvalidFunctionType;
            if (std.meta.activeTag(ty.composite) != std.meta.activeTag(types.items[supertype].composite)) return error.InvalidFunctionType;
            if (ty.shared != types.items[supertype].shared) return error.InvalidFunctionType;
            try validateSubtype(ty, types.items[supertype], types.items);
        }
        try validateTypeReferences(ty, types.items, index);
    }
    try validateDescriptors(types.items);
    return types.toOwnedSlice(allocator);
}

fn readSubType(allocator: std.mem.Allocator, cursor: *Cursor, group: u32) Error!TypeDef {
    const first = try cursor.byte();
    var is_final = true;
    var supertypes: []u32 = &.{};
    var composite_code = first;
    if (first == 0x4f or first == 0x50) {
        is_final = first == 0x4f;
        const super_count = try cursor.readU32();
        if (super_count > 1) return error.InvalidFunctionType;
        supertypes = try allocator.alloc(u32, super_count);
        for (supertypes) |*supertype| supertype.* = try cursor.readU32();
        composite_code = try cursor.byte();
    }
    var shared = false;
    if (composite_code == 0x65) {
        shared = true;
        composite_code = try cursor.byte();
    }
    if (shared) return error.UnsupportedFeature;
    var describes_index: ?u32 = null;
    var descriptor_index: ?u32 = null;
    if (composite_code == 0x4c) {
        describes_index = try cursor.readU32();
        composite_code = try cursor.byte();
    }
    if (composite_code == 0x4d) {
        descriptor_index = try cursor.readU32();
        composite_code = try cursor.byte();
    }
    const composite: CompositeType = switch (composite_code) {
        0x60 => .{ .function = try readFunctionType(allocator, cursor) },
        0x5f => .{ .structure = try readStructFields(allocator, cursor) },
        0x5e => .{ .array = try readFieldType(cursor) },
        else => return error.InvalidFunctionType,
    };
    return .{
        .composite = composite,
        .final = is_final,
        .supertypes = supertypes,
        .group = group,
        .shared = shared,
        .descriptor_index = descriptor_index,
        .describes_index = describes_index,
    };
}

fn readFunctionType(allocator: std.mem.Allocator, cursor: *Cursor) Error!FuncType {
    return .{
        .params = try parseValueVector(allocator, cursor),
        .results = try parseValueVector(allocator, cursor),
    };
}

fn readStructFields(allocator: std.mem.Allocator, cursor: *Cursor) Error![]FieldType {
    const count = try cursor.readU32();
    if (count > MaxStructFields) return error.TooManyLocals;
    const fields = try allocator.alloc(FieldType, count);
    for (fields) |*field| field.* = try readFieldType(cursor);
    return fields;
}

fn readFieldType(cursor: *Cursor) Error!FieldType {
    const storage_byte = if (cursor.offset < cursor.bytes.len) cursor.bytes[cursor.offset] else return error.UnexpectedEnd;
    const storage: StorageType = switch (storage_byte) {
        0x78 => blk: {
            _ = try cursor.byte();
            break :blk .i8;
        },
        0x77 => blk: {
            _ = try cursor.byte();
            break :blk .i16;
        },
        else => .{ .value = try readValueType(cursor) },
    };
    const mutable = switch (try cursor.byte()) {
        0 => false,
        1 => true,
        else => return error.InvalidFunctionType,
    };
    return .{ .storage = storage, .mutable = mutable };
}

fn validateTypeReferences(ty: TypeDef, types: []const TypeDef, current_index: usize) Error!void {
    const group_end = groupEnd(types, ty.group);
    switch (ty.composite) {
        .function => |function| {
            for (function.params) |value_type| try validateValueTypeReference(value_type, types.len, group_end);
            for (function.results) |value_type| try validateValueTypeReference(value_type, types.len, group_end);
        },
        .structure => |fields| for (fields) |field| switch (field.storage) {
            .value => |value_type| try validateValueTypeReference(value_type, types.len, group_end),
            .i8, .i16 => {},
        },
        .array => |field| switch (field.storage) {
            .value => |value_type| try validateValueTypeReference(value_type, types.len, group_end),
            .i8, .i16 => {},
        },
    }
    if (ty.descriptor_index) |index| {
        if (index >= types.len or index >= group_end) return error.InvalidTypeIndex;
    }
    if (ty.describes_index) |index| {
        if (index >= types.len or index >= current_index or index >= group_end) return error.InvalidTypeIndex;
    }
}

fn validateDescriptors(types: []const TypeDef) Error!void {
    for (types, 0..) |ty, index| {
        if (ty.descriptor_index == null and ty.describes_index == null) continue;
        if (ty.composite != .structure) return error.InvalidDescriptor;

        if (ty.descriptor_index) |descriptor_index| {
            const descriptor = types[descriptor_index];
            if (descriptor.composite != .structure or descriptor.describes_index != @as(u32, @intCast(index))) return error.InvalidDescriptor;
            if (ty.final != descriptor.final or ty.shared != descriptor.shared) return error.InvalidDescriptor;
        }
        if (ty.describes_index) |described_index| {
            const described = types[described_index];
            if (described.composite != .structure or described.descriptor_index != @as(u32, @intCast(index))) return error.InvalidDescriptor;
            if (ty.final != described.final or ty.shared != described.shared) return error.InvalidDescriptor;
        }

        if (ty.supertypes.len == 1) {
            const super = types[ty.supertypes[0]];
            if (ty.descriptor_index) |descriptor_index| {
                if (super.descriptor_index) |super_descriptor| {
                    if (types[descriptor_index].supertypes.len != 1 or types[descriptor_index].supertypes[0] != super_descriptor) return error.InvalidDescriptor;
                }
            } else if (super.descriptor_index != null) return error.InvalidDescriptor;
            if (ty.describes_index) |described_index| {
                if (super.describes_index) |super_described| {
                    if (types[described_index].supertypes.len != 1 or types[described_index].supertypes[0] != super_described) return error.InvalidDescriptor;
                } else return error.InvalidDescriptor;
            } else if (super.describes_index != null) return error.InvalidDescriptor;
        }
    }
}

fn groupEnd(types: []const TypeDef, group: u32) usize {
    for (types, 0..) |ty, index| if (ty.group > group) return index;
    return types.len;
}

fn validateValueTypeReference(value_type: ValueType, type_count: usize, group_end: usize) Error!void {
    switch (value_type) {
        .gc_ref => |reference| switch (reference.heap) {
            .type_index => |index| {
                if (index >= type_count) return error.InvalidTypeIndex;
                if (index >= group_end) return error.InvalidTypeIndex;
            },
            .exact_index => |index| {
                if (index >= type_count) return error.InvalidTypeIndex;
                if (index >= group_end) return error.InvalidTypeIndex;
            },
            .abstract => {},
        },
        else => {},
    }
}

fn functionType(types: []const TypeDef, index: u32) Error!FuncType {
    if (index >= types.len) return error.InvalidTypeIndex;
    return switch (types[index].composite) {
        .function => |ty| ty,
        else => error.InvalidFunctionType,
    };
}

fn validateSubtype(subtype: TypeDef, supertype: TypeDef, types: []const TypeDef) Error!void {
    switch (subtype.composite) {
        .function => |sub_func| {
            const super_func = supertype.composite.function;
            if (sub_func.params.len != super_func.params.len or sub_func.results.len != super_func.results.len) return error.InvalidFunctionType;
            for (sub_func.params, super_func.params) |sub_param, super_param| {
                if (!valueTypeAssignable(super_param, sub_param, types)) return error.InvalidFunctionType;
            }
            for (sub_func.results, super_func.results) |sub_result, super_result| {
                if (!valueTypeAssignable(sub_result, super_result, types)) return error.InvalidFunctionType;
            }
        },
        .structure => |sub_fields| {
            const super_fields = supertype.composite.structure;
            if (sub_fields.len < super_fields.len) return error.InvalidFunctionType;
            for (super_fields, 0..) |super_field, i| try validateFieldSubtype(sub_fields[i], super_field, types);
        },
        .array => |sub_field| try validateFieldSubtype(sub_field, supertype.composite.array, types),
    }
}

fn validateFieldSubtype(sub_field: FieldType, super_field: FieldType, types: []const TypeDef) Error!void {
    if (sub_field.mutable != super_field.mutable) return error.InvalidFunctionType;
    if (std.meta.activeTag(sub_field.storage) != std.meta.activeTag(super_field.storage)) return error.InvalidFunctionType;
    switch (sub_field.storage) {
        .i8, .i16 => {},
        .value => |sub_value| {
            const super_value = super_field.storage.value;
            if (sub_field.mutable) {
                if (!valueTypeEql(sub_value, super_value)) return error.InvalidFunctionType;
            } else if (!valueTypeAssignable(sub_value, super_value, types)) return error.InvalidFunctionType;
        },
    }
}

fn isFunctionType(types: []const TypeDef, index: u32) bool {
    if (index >= types.len) return false;
    return types[index].composite == .function;
}

fn validateValueTypeIndex(value_type: ValueType, types: []const TypeDef) Error!void {
    switch (value_type) {
        .gc_ref => |reference| switch (reference.heap) {
            .type_index => |index| if (index >= types.len) return error.InvalidTypeIndex,
            .exact_index => |index| if (index >= types.len) return error.InvalidTypeIndex,
            .abstract => {},
        },
        else => {},
    }
}

fn validateHeapTypeIndex(heap_type: HeapType, types: []const TypeDef) Error!void {
    switch (heap_type) {
        .type_index => |index| if (index >= types.len) return error.InvalidTypeIndex,
        .exact_index => |index| if (index >= types.len) return error.InvalidTypeIndex,
        .abstract => {},
    }
}

fn parseValueVector(allocator: std.mem.Allocator, cursor: *Cursor) Error![]ValueType {
    const count = try cursor.readU32();
    if (count > MaxTypeValues) return error.TooManyTypes;
    const values = try allocator.alloc(ValueType, count);
    for (values) |*value_type| value_type.* = try readValueType(cursor);
    return values;
}

fn readValueType(cursor: *Cursor) Error!ValueType {
    return switch (try cursor.byte()) {
        0x7b => .v128,
        0x69 => .exnref,
        0x70 => .funcref,
        0x6f => .externref,
        0x6e => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .any } } },
        0x6d => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .eq } } },
        0x6c => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .i31 } } },
        0x6b => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .structure } } },
        0x6a => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .array } } },
        0x71 => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .none } } },
        0x72 => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .noextern } } },
        0x73 => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .nofunc } } },
        0x74 => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .noexn } } },
        0x7f => .i32,
        0x7e => .i64,
        0x7d => .f32,
        0x7c => .f64,
        0x63 => try readRefValueType(cursor, true),
        0x64 => try readRefValueType(cursor, false),
        else => error.UnsupportedValueType,
    };
}

fn readRefValueType(cursor: *Cursor, nullable: bool) Error!ValueType {
    const heap = try readHeapType(cursor);
    if (heap == .exact_index) return error.UnsupportedValueType;
    return .{ .gc_ref = .{ .nullable = nullable, .heap = heap } };
}

fn readHeapType(cursor: *Cursor) Error!HeapType {
    if (cursor.offset < cursor.bytes.len and cursor.bytes[cursor.offset] == 0x62) {
        _ = try cursor.byte();
        return .{ .exact_index = try cursor.readU32() };
    }
    const encoded = try cursor.signed(33);
    if (encoded >= 0) return .{ .type_index = @intCast(encoded) };
    return .{ .abstract = switch (encoded) {
        -16 => .func,
        -17 => .external,
        -18 => .any,
        -19 => .eq,
        -20 => .i31,
        -21 => .structure,
        -22 => .array,
        -23 => .exn,
        -15 => .none,
        -14 => .noextern,
        -13 => .nofunc,
        -12 => .noexn,
        else => return error.UnsupportedValueType,
    } };
}

fn readName(cursor: *Cursor) Error![]const u8 {
    const length = try cursor.readU32();
    const bytes = try cursor.take(length);
    if (!std.unicode.utf8ValidateSlice(bytes)) return error.InvalidSectionPayload;
    return bytes;
}

fn readMemoryLimits(cursor: *Cursor) Error!MemoryType {
    const flags = try cursor.readU32();
    if (flags & ~@as(u32, 0x07) != 0) return error.InvalidLimits;
    const has_max = flags & 1 != 0;
    const shared = flags & 2 != 0;
    const memory64 = flags & 4 != 0;
    const min = try cursor.readU64();
    const address_limit: u64 = if (memory64) (@as(u64, 1) << 48) else 65536;
    if (min > address_limit) return error.InvalidLimits;
    if (has_max) {
        const max = try cursor.readU64();
        if (min > max or max > address_limit) return error.InvalidLimits;
    } else if (shared) return error.InvalidLimits;
    return .{ .address_type = if (memory64) .i64 else .i32, .shared = shared };
}

fn readTableTypeAndLimits(cursor: *Cursor, types: []const TypeDef) Error!TableType {
    const element_type = try readValueType(cursor);
    try validateValueTypeIndex(element_type, types);
    if (!isReferenceType(element_type)) return error.UnsupportedValueType;
    const flags = try cursor.readU32();
    if (flags & ~@as(u32, 7) != 0) return error.InvalidLimits;
    const has_max = flags & 1 != 0;
    const shared = flags & 2 != 0;
    if (shared) return error.UnsupportedFeature;
    const table64 = flags & 4 != 0;
    const min = try cursor.readU64();
    var max: ?u64 = null;
    if (has_max) {
        max = try cursor.readU64();
        if (min > max.?) return error.InvalidLimits;
    }
    if (!table64 and (min > 0xffff_ffff or (max != null and max.? > 0xffff_ffff))) return error.InvalidLimits;
    return .{
        .element_type = element_type,
        .index_type = if (table64) .i64 else .i32,
        .shared = shared,
    };
}

fn parseImports(
    allocator: std.mem.Allocator,
    payload: []const u8,
    types: []const TypeDef,
    function_types: *std.ArrayList(u32),
    imported_function_count: *usize,
    memories: *std.ArrayList(MemoryType),
    globals: *std.ArrayList(GlobalType),
    tables: *std.ArrayList(TableType),
    tag_types: *std.ArrayList(u32),
) Error!void {
    var cursor = Cursor{ .bytes = payload };
    const count = try cursor.readU32();
    if (count > MaxImports) return error.InvalidImport;
    for (0..count) |_| {
        _ = try readName(&cursor);
        _ = try readName(&cursor);
        switch (try cursor.byte()) {
            0 => {
                const type_index = try cursor.readU32();
                if (!isFunctionType(types, type_index)) return error.InvalidTypeIndex;
                try function_types.append(allocator, type_index);
                imported_function_count.* += 1;
            },
            1 => {
                try tables.append(allocator, try readTableTypeAndLimits(&cursor, types));
            },
            2 => try memories.append(allocator, try readMemoryLimits(&cursor)),
            3 => {
                const global_type = try readValueType(&cursor);
                try validateValueTypeIndex(global_type, types);
                const mutability = try cursor.byte();
                if (mutability > 1) return error.InvalidImport;
                try globals.append(allocator, .{ .value_type = global_type, .mutable = mutability == 1 });
            },
            4 => {
                if (try cursor.byte() != 0) return error.InvalidImport;
                const type_index = try cursor.readU32();
                if (!isFunctionType(types, type_index) or (try functionType(types, type_index)).results.len != 0) return error.InvalidTypeIndex;
                try tag_types.append(allocator, type_index);
            },
            else => return error.InvalidImport,
        }
    }
    if (cursor.offset != payload.len) return error.InvalidSectionPayload;
}

fn parseTables(allocator: std.mem.Allocator, payload: []const u8, types: []const TypeDef, globals: []const GlobalType, function_types: []const u32, pending_function_references: *std.ArrayList(u32)) Error![]TableType {
    var cursor = Cursor{ .bytes = payload };
    const count = try cursor.readU32();
    if (count > MaxTables) return error.InvalidLimits;
    const tables = try allocator.alloc(TableType, count);
    for (tables) |*table| {
        const has_init_expr = if (cursor.offset < payload.len and payload[cursor.offset] == 0x40) blk: {
            _ = try cursor.byte();
            if (try cursor.byte() != 0) return error.InvalidLimits;
            break :blk true;
        } else false;
        table.* = try readTableTypeAndLimits(&cursor, types);
        if (has_init_expr) {
            const initial_type = try readConstExprType(allocator, &cursor, types, globals, function_types, pending_function_references, null);
            if (!valueTypeAssignable(initial_type, table.element_type, types)) return error.TypeMismatch;
        } else if (!isDefaultableValueType(table.element_type)) return error.TypeMismatch;
    }
    if (cursor.offset != payload.len) return error.InvalidSectionPayload;
    return tables;
}

fn parseTags(allocator: std.mem.Allocator, payload: []const u8, types: []const TypeDef) Error![]u32 {
    var cursor = Cursor{ .bytes = payload };
    const count = try cursor.readU32();
    if (count > MaxTags) return error.InvalidSectionPayload;
    const result = try allocator.alloc(u32, count);
    for (result) |*type_index| {
        if (try cursor.byte() != 0) return error.InvalidSectionPayload;
        type_index.* = try cursor.readU32();
        if (!isFunctionType(types, type_index.*) or (try functionType(types, type_index.*)).results.len != 0) return error.InvalidTypeIndex;
    }
    if (cursor.offset != payload.len) return error.InvalidSectionPayload;
    return result;
}

fn validateExports(
    allocator: std.mem.Allocator,
    payload: []const u8,
    function_count: usize,
    table_count: usize,
    memory_count: usize,
    global_count: usize,
    tag_count: usize,
) Error!void {
    var cursor = Cursor{ .bytes = payload };
    const count = try cursor.readU32();
    if (count > MaxExports) return error.InvalidExport;
    var names = std.ArrayList([]const u8).empty;
    for (0..count) |_| {
        const name = try readName(&cursor);
        for (names.items) |previous| {
            if (std.mem.eql(u8, name, previous)) return error.DuplicateExport;
        }
        try names.append(allocator, name);
        const kind = try cursor.byte();
        const index = try cursor.readU32();
        const limit: u64 = switch (kind) {
            0 => function_count,
            1 => table_count,
            2 => memory_count,
            3 => global_count,
            4 => tag_count,
            else => return error.InvalidExport,
        };
        if (index >= limit) return error.InvalidExport;
    }
    if (cursor.offset != payload.len) return error.InvalidSectionPayload;
}

fn validateStart(payload: []const u8, function_types: []const u32, types: []const TypeDef) Error!void {
    var cursor = Cursor{ .bytes = payload };
    const index = try cursor.readU32();
    if (cursor.offset != payload.len) return error.InvalidSectionPayload;
    if (index >= function_types.len) return error.InvalidStartFunction;
    const ty = try functionType(types, function_types[index]);
    if (ty.params.len != 0 or ty.results.len != 0) return error.InvalidStartFunction;
}

fn readSectionU32(payload: []const u8) Error!u32 {
    var cursor = Cursor{ .bytes = payload };
    const value = try cursor.readU32();
    if (cursor.offset != payload.len) return error.InvalidSectionPayload;
    return value;
}

fn validateElements(
    allocator: std.mem.Allocator,
    payload: []const u8,
    types: []const TypeDef,
    tables: []const TableType,
    globals: []const GlobalType,
    function_types: []const u32,
    pending_function_references: *std.ArrayList(u32),
    declared_functions: []bool,
) Error![]ValueType {
    var cursor = Cursor{ .bytes = payload };
    const count = try cursor.readU32();
    if (count > 100_000) return error.InvalidElementSegment;
    const element_types = try allocator.alloc(ValueType, count);
    for (element_types) |*segment_type| {
        const flags = try cursor.readU32();
        var element_type: ValueType = .funcref;
        switch (flags) {
            0 => {
                try requireTable(tables, 0);
                if (!valueTypeAssignable(.funcref, tables[0].element_type, types)) return error.TypeMismatch;
                if (!valueTypeEql(try readConstExprType(allocator, &cursor, types, globals, function_types, pending_function_references, null), tables[0].index_type)) return error.TypeMismatch;
                if (try cursor.byte() != 0) return error.InvalidElementSegment;
                try readFunctionIndexVector(&cursor, function_types, declared_functions);
            },
            1 => {
                if (try cursor.byte() != 0) return error.InvalidElementSegment;
                try readFunctionIndexVector(&cursor, function_types, declared_functions);
            },
            2 => {
                const table_index = try cursor.readU32();
                try requireTable(tables, table_index);
                if (!valueTypeAssignable(.funcref, tables[table_index].element_type, types)) return error.TypeMismatch;
                if (!valueTypeEql(try readConstExprType(allocator, &cursor, types, globals, function_types, pending_function_references, null), tables[table_index].index_type)) return error.TypeMismatch;
                if (try cursor.byte() != 0) return error.InvalidElementSegment;
                try readFunctionIndexVector(&cursor, function_types, declared_functions);
            },
            3 => {
                if (try cursor.byte() != 0) return error.InvalidElementSegment;
                try readFunctionIndexVector(&cursor, function_types, declared_functions);
            },
            4 => {
                try requireTable(tables, 0);
                element_type = tables[0].element_type;
                if (!valueTypeEql(try readConstExprType(allocator, &cursor, types, globals, function_types, pending_function_references, null), tables[0].index_type)) return error.TypeMismatch;
                try readElementExpressionVector(allocator, &cursor, tables[0].element_type, types, globals, function_types, pending_function_references, declared_functions);
            },
            5 => {
                const declared_element_type = try readValueType(&cursor);
                try validateValueTypeIndex(declared_element_type, types);
                if (!isReferenceType(declared_element_type)) return error.InvalidElementSegment;
                try readElementExpressionVector(allocator, &cursor, declared_element_type, types, globals, function_types, pending_function_references, declared_functions);
                segment_type.* = declared_element_type;
                continue;
            },
            6 => {
                const table_index = try cursor.readU32();
                try requireTable(tables, table_index);
                if (!valueTypeEql(try readConstExprType(allocator, &cursor, types, globals, function_types, pending_function_references, null), tables[table_index].index_type)) return error.TypeMismatch;
                const declared_element_type = try readValueType(&cursor);
                try validateValueTypeIndex(declared_element_type, types);
                if (!valueTypeAssignable(declared_element_type, tables[table_index].element_type, types)) return error.TypeMismatch;
                segment_type.* = declared_element_type;
                try readElementExpressionVector(allocator, &cursor, declared_element_type, types, globals, function_types, pending_function_references, declared_functions);
                continue;
            },
            7 => {
                const declared_element_type = try readValueType(&cursor);
                try validateValueTypeIndex(declared_element_type, types);
                if (!isReferenceType(declared_element_type)) return error.InvalidElementSegment;
                try readElementExpressionVector(allocator, &cursor, declared_element_type, types, globals, function_types, pending_function_references, declared_functions);
                segment_type.* = declared_element_type;
                continue;
            },
            else => return error.InvalidElementSegment,
        }
        segment_type.* = element_type;
    }
    if (cursor.offset != payload.len) return error.InvalidSectionPayload;
    return element_types;
}

fn readFunctionIndexVector(cursor: *Cursor, function_types: []const u32, declared_functions: []bool) Error!void {
    const count = try cursor.readU32();
    for (0..count) |_| {
        const index = try cursor.readU32();
        if (index >= function_types.len) return error.InvalidFunctionIndex;
        declared_functions[index] = true;
    }
}

fn readElementExpressionVector(allocator: std.mem.Allocator, cursor: *Cursor, expected: ValueType, types: []const TypeDef, globals: []const GlobalType, function_types: []const u32, pending_function_references: *std.ArrayList(u32), declared_functions: []bool) Error!void {
    const count = try cursor.readU32();
    for (0..count) |_| {
        if (!valueTypeAssignable(try readConstExprType(allocator, cursor, types, globals, function_types, pending_function_references, declared_functions), expected, types)) return error.TypeMismatch;
    }
}

fn requireTable(tables: []const TableType, index: u32) Error!void {
    if (index >= tables.len) return error.InvalidTableIndex;
}

fn isReferenceType(value_type: ValueType) bool {
    return switch (value_type) {
        .funcref, .externref, .exnref, .gc_ref, .bot => true,
        else => false,
    };
}

fn isNumericOrVector(value_type: ValueType) bool {
    return switch (value_type) {
        .i32, .i64, .f32, .f64, .v128, .bot => true,
        else => false,
    };
}

fn isDefaultableValueType(value_type: ValueType) bool {
    return switch (value_type) {
        .gc_ref => |reference| reference.nullable,
        .funcref, .externref, .exnref, .i32, .i64, .f32, .f64, .v128 => true,
        .bot => false,
    };
}

fn setLocal(allocator: std.mem.Allocator, locals_init: []bool, init_stack: *std.ArrayList(u32), index: u32) Error!void {
    if (!locals_init[index]) {
        try init_stack.append(allocator, index);
        locals_init[index] = true;
    }
}

fn resetLocals(locals_init: []bool, init_stack: *std.ArrayList(u32), height: usize) void {
    while (init_stack.items.len > height) {
        const index = init_stack.pop().?;
        locals_init[index] = false;
    }
}

fn validateDataSegments(allocator: std.mem.Allocator, payload: []const u8, types: []const TypeDef, memories: []const MemoryType, globals: []const GlobalType, function_types: []const u32, pending_function_references: *std.ArrayList(u32)) Error!u32 {
    var cursor = Cursor{ .bytes = payload };
    const count = try cursor.readU32();
    if (count > 100_000) return error.InvalidDataSegment;
    for (0..count) |_| {
        const flags = try cursor.readU32();
        switch (flags) {
            0 => {
                if (memories.len == 0) return error.InvalidMemoryIndex;
                if (!valueTypeEql(try readConstExprType(allocator, &cursor, types, globals, function_types, pending_function_references, null), memories[0].address_type)) return error.TypeMismatch;
            },
            1 => {},
            2 => {
                const memory_index = try cursor.readU32();
                if (memory_index >= memories.len) return error.InvalidMemoryIndex;
                if (!valueTypeEql(try readConstExprType(allocator, &cursor, types, globals, function_types, pending_function_references, null), memories[memory_index].address_type)) return error.TypeMismatch;
            },
            else => return error.InvalidDataSegment,
        }
        const byte_count = try cursor.readU32();
        _ = try cursor.take(byte_count);
    }
    if (cursor.offset != payload.len) return error.InvalidSectionPayload;
    return count;
}

fn readMemArg(cursor: *Cursor, memories: []const MemoryType, opcode: u8) Error!MemoryArgument {
    return readMemArgWithMax(cursor, memories, naturalAlignment(opcode));
}

fn readMemArgWithMax(cursor: *Cursor, memories: []const MemoryType, max_alignment: u32) Error!MemoryArgument {
    const align_flags = try cursor.readU32();
    var memory_index: u32 = 0;
    var alignment = align_flags;
    if (align_flags >= 128) return error.InvalidSectionPayload;
    if (align_flags & 0x40 != 0) {
        memory_index = try cursor.readU32();
        alignment = align_flags & 0x3f;
    }
    if (memory_index >= memories.len) return error.InvalidMemoryIndex;
    if (alignment > max_alignment) return error.InvalidSectionPayload;
    if (memories[memory_index].address_type == .i64) {
        _ = try cursor.readU64();
    } else {
        _ = try cursor.readU32();
    }
    return .{
        .address_type = memories[memory_index].address_type,
        .shared = memories[memory_index].shared,
        .index = memory_index,
        .alignment = alignment,
    };
}

fn naturalAlignment(opcode: u8) u32 {
    return switch (opcode) {
        0x28, 0x2a, 0x34, 0x35, 0x36, 0x38, 0x3e => 2,
        0x29, 0x2b, 0x37 => 3,
        0x2e, 0x2f, 0x32, 0x33, 0x3b, 0x3d => 1,
        else => 0,
    };
}

fn loadType(opcode: u8) ValueType {
    return switch (opcode) {
        0x28, 0x2c...0x2f => .i32,
        0x29, 0x30...0x35 => .i64,
        0x2a => .f32,
        0x2b => .f64,
        else => unreachable,
    };
}

fn storeType(opcode: u8) ValueType {
    return switch (opcode) {
        0x36, 0x3a, 0x3b => .i32,
        0x37, 0x3c...0x3e => .i64,
        0x38 => .f32,
        0x39 => .f64,
        else => unreachable,
    };
}

fn parseFunctionTypes(allocator: std.mem.Allocator, payload: []const u8, types: []const TypeDef) Error![]u32 {
    var cursor = Cursor{ .bytes = payload };
    const count = try cursor.readU32();
    if (count > MaxFunctions) return error.TooManyTypes;
    const result = try allocator.alloc(u32, count);
    for (result) |*type_index| {
        type_index.* = try cursor.readU32();
        if (!isFunctionType(types, type_index.*)) return error.InvalidTypeIndex;
    }
    if (cursor.offset != payload.len) return error.InvalidSectionPayload;
    return result;
}

fn parseMemories(allocator: std.mem.Allocator, payload: []const u8) Error![]MemoryType {
    var cursor = Cursor{ .bytes = payload };
    const count = try cursor.readU32();
    if (count > MaxMemories) return error.InvalidLimits;
    const memories = try allocator.alloc(MemoryType, count);
    for (memories) |*memory| {
        memory.* = try readMemoryLimits(&cursor);
    }
    if (cursor.offset != payload.len) return error.InvalidSectionPayload;
    return memories;
}

fn parseGlobals(allocator: std.mem.Allocator, payload: []const u8, types: []const TypeDef, imported_globals: []const GlobalType, function_types: []const u32, pending_function_references: *std.ArrayList(u32)) Error![]GlobalType {
    var cursor = Cursor{ .bytes = payload };
    const count = try cursor.readU32();
    if (count > MaxGlobals) return error.InvalidSectionPayload;
    const globals = try allocator.alloc(GlobalType, count);
    var visible = std.ArrayList(GlobalType).empty;
    try visible.appendSlice(allocator, imported_globals);
    for (globals) |*global| {
        global.value_type = try readValueType(&cursor);
        try validateValueTypeIndex(global.value_type, types);
        global.mutable = switch (try cursor.byte()) {
            0 => false,
            1 => true,
            else => return error.InvalidSectionPayload,
        };
        const initializer_type = try readConstExprType(allocator, &cursor, types, visible.items, function_types, pending_function_references, null);
        if (!valueTypeAssignable(initializer_type, global.value_type, types)) return error.TypeMismatch;
        try visible.append(allocator, global.*);
    }
    if (cursor.offset != payload.len) return error.InvalidSectionPayload;
    return globals;
}

fn readConstExprType(allocator: std.mem.Allocator, cursor: *Cursor, types: []const TypeDef, globals: []const GlobalType, function_types: []const u32, pending_function_references: *std.ArrayList(u32), declared_functions: ?[]bool) Error!ValueType {
    var stack: [MaxTypeValues]ValueType = undefined;
    var height: usize = 0;
    while (true) {
        switch (try cursor.byte()) {
            0x0b => {
                if (height != 1) return error.InvalidSectionPayload;
                return stack[0];
            },
            0x41 => {
                _ = try cursor.signed(32);
                try pushConst(&stack, &height, .i32);
            },
            0x42 => {
                _ = try cursor.signed(64);
                try pushConst(&stack, &height, .i64);
            },
            0x43 => {
                _ = try cursor.take(4);
                try pushConst(&stack, &height, .f32);
            },
            0x44 => {
                _ = try cursor.take(8);
                try pushConst(&stack, &height, .f64);
            },
            0x23 => {
                const index = try cursor.readU32();
                if (index >= globals.len) return error.InvalidGlobalIndex;
                if (globals[index].mutable) return error.ImmutableGlobal;
                try pushConst(&stack, &height, globals[index].value_type);
            },
            0xd0 => {
                const heap_type = try readHeapType(cursor);
                try validateHeapTypeIndex(heap_type, types);
                try pushConst(&stack, &height, try valueTypeFromHeap(heap_type, true));
            },
            0xd2 => {
                const function_index = try cursor.readU32();
                if (function_index >= function_types.len) return error.InvalidFunctionIndex;
                try pending_function_references.append(allocator, function_index);
                if (declared_functions) |declared| declared[function_index] = true;
                try pushConst(&stack, &height, concreteRef(function_types[function_index], false));
            },
            0x6a...0x6c => try constBinary(&stack, &height, .i32),
            0x7c...0x7e => try constBinary(&stack, &height, .i64),
            0xfb => try readConstGcInstruction(cursor, &stack, &height, types),
            0xfd => {
                if (try cursor.readU32() != 0x0c) return error.UnsupportedInstruction;
                _ = try cursor.take(16);
                try pushConst(&stack, &height, .v128);
            },
            else => return error.UnsupportedInstruction,
        }
    }
}

fn pushConst(stack: *[MaxTypeValues]ValueType, height: *usize, value_type: ValueType) Error!void {
    if (height.* == stack.len) return error.StackOverflow;
    stack[height.*] = value_type;
    height.* += 1;
}

fn popConstExpected(stack: *[MaxTypeValues]ValueType, height: *usize, expected: ValueType, types: []const TypeDef) Error!void {
    if (height.* == 0) return error.StackUnderflow;
    height.* -= 1;
    if (!valueTypeAssignable(stack[height.*], expected, types)) return error.TypeMismatch;
}

fn readConstGcInstruction(cursor: *Cursor, stack: *[MaxTypeValues]ValueType, height: *usize, types: []const TypeDef) Error!void {
    switch (try cursor.readU32()) {
        0x00 => {
            const index = try cursor.readU32();
            const fields = try structureFields(types, index);
            if (types[index].descriptor_index != null) return error.InvalidDescriptor;
            var i = fields.len;
            while (i > 0) {
                i -= 1;
                try popConstExpected(stack, height, storageValueType(fields[i].storage), types);
            }
            try pushConst(stack, height, concreteRef(index, false));
        },
        0x01 => {
            const index = try cursor.readU32();
            const fields = try structureFields(types, index);
            if (types[index].descriptor_index != null) return error.InvalidDescriptor;
            for (fields) |field| if (!isDefaultableStorage(field.storage)) return error.TypeMismatch;
            try pushConst(stack, height, concreteRef(index, false));
        },
        0x06 => {
            const index = try cursor.readU32();
            const field = try arrayField(types, index);
            try popConstExpected(stack, height, .i32, types);
            try popConstExpected(stack, height, storageValueType(field.storage), types);
            try pushConst(stack, height, concreteRef(index, false));
        },
        0x07 => {
            const index = try cursor.readU32();
            const field = try arrayField(types, index);
            if (!isDefaultableStorage(field.storage)) return error.TypeMismatch;
            try popConstExpected(stack, height, .i32, types);
            try pushConst(stack, height, concreteRef(index, false));
        },
        0x08 => {
            const index = try cursor.readU32();
            const count = try cursor.readU32();
            const field = try arrayField(types, index);
            if (count > MaxTypeValues) return error.StackOverflow;
            var i = count;
            while (i > 0) {
                i -= 1;
                try popConstExpected(stack, height, storageValueType(field.storage), types);
            }
            try pushConst(stack, height, concreteRef(index, false));
        },
        0x1a => {
            try popConstExpected(stack, height, .externref, types);
            try pushConst(stack, height, abstractRef(.any, true));
        },
        0x1b => {
            try popConstExpected(stack, height, abstractRef(.any, true), types);
            try pushConst(stack, height, .externref);
        },
        0x1c => {
            try popConstExpected(stack, height, .i32, types);
            try pushConst(stack, height, abstractRef(.i31, false));
        },
        else => return error.UnsupportedInstruction,
    }
}

fn constBinary(stack: *[MaxTypeValues]ValueType, height: *usize, value_type: ValueType) Error!void {
    if (height.* < 2) return error.StackUnderflow;
    height.* -= 1;
    if (!valueTypeEql(stack[height.*], value_type)) return error.TypeMismatch;
    height.* -= 1;
    if (!valueTypeEql(stack[height.*], value_type)) return error.TypeMismatch;
    stack[height.*] = value_type;
    height.* += 1;
}

fn validateCode(
    allocator: std.mem.Allocator,
    payload: []const u8,
    types: []const TypeDef,
    function_types: []const u32,
    imported_function_count: usize,
    defined_function_count: usize,
    memories: []const MemoryType,
    globals: []const GlobalType,
    tables: []const TableType,
    element_types: []const ValueType,
    data_count: ?u32,
    tag_types: []const u32,
    declared_functions: []const bool,
) Error!void {
    var cursor = Cursor{ .bytes = payload };
    const count = try cursor.readU32();
    if (count != defined_function_count) return error.FunctionCodeCountMismatch;
    for (0..count) |function_index| {
        const body_size = try cursor.readU32();
        const body = try cursor.take(body_size);
        const type_index = function_types[imported_function_count + function_index];
        try validateBody(allocator, body, try functionType(types, type_index), types, function_types, memories, globals, tables, element_types, data_count, tag_types, declared_functions);
    }
    if (cursor.offset != payload.len) return error.InvalidSectionPayload;
}

fn validateBody(
    allocator: std.mem.Allocator,
    body: []const u8,
    function_type: FuncType,
    types: []const TypeDef,
    function_types: []const u32,
    memories: []const MemoryType,
    globals: []const GlobalType,
    tables: []const TableType,
    element_types: []const ValueType,
    data_count: ?u32,
    tag_types: []const u32,
    declared_functions: []const bool,
) Error!void {
    var cursor = Cursor{ .bytes = body };
    const local_groups = try cursor.readU32();
    if (local_groups > MaxLocals) return error.TooManyLocals;
    var locals = std.ArrayList(ValueType).empty;
    defer locals.deinit(allocator);
    for (function_type.params) |param| try locals.append(allocator, param);
    for (0..local_groups) |_| {
        const local_count = try cursor.readU32();
        if (local_count > MaxLocals or locals.items.len + local_count > MaxLocals) return error.TooManyLocals;
        const local_type = try readValueType(&cursor);
        try validateValueTypeIndex(local_type, types);
        for (0..local_count) |_| try locals.append(allocator, local_type);
    }

    const locals_init = try allocator.alloc(bool, locals.items.len);
    defer allocator.free(locals_init);
    for (locals.items, 0..) |local_type, index| {
        locals_init[index] = index < function_type.params.len or isDefaultableValueType(local_type);
    }
    var init_stack = std.ArrayList(u32).empty;
    defer init_stack.deinit(allocator);

    var stack: [MaxStackValues]ValueType = undefined;
    var height: usize = 0;
    var frames: [MaxControlDepth]ControlFrame = undefined;
    frames[0] = .{ .kind = .function, .height = 0, .init_height = 0, .signature = function_type, .types = types };
    var frame_count: usize = 1;
    var ended = false;
    while (cursor.offset < body.len) {
        const opcode = try cursor.byte();
        const frame = &frames[frame_count - 1];
        switch (opcode) {
            0x00 => {
                height = frame.height;
                frame.unreachable_state = true;
            },
            0x01 => {},
            0x02, 0x03, 0x04 => {
                const signature = try readBlockType(allocator, &cursor, types);
                if (opcode == 0x04) try popExpected(&stack, &height, .i32, frame);
                try enterControl(&stack, &height, &frames, &frame_count, signature, switch (opcode) {
                    0x02 => .block,
                    0x03 => .loop,
                    else => .if_then,
                }, frame, init_stack.items.len);
            },
            0x05 => {
                if (frame.kind != .if_then) return error.InvalidSectionPayload;
                try finishArm(&stack, &height, frame);
                resetLocals(locals_init, &init_stack, frame.init_height);
                height = frame.height;
                for (frame.signature.params) |param| try push(&stack, &height, param);
                frame.kind = .if_else;
                frame.unreachable_state = false;
            },
            0x0b => {
                if (frame.kind == .if_then and !sameTypes(frame.signature.params, frame.signature.results)) return error.TypeMismatch;
                try finishArm(&stack, &height, frame);
                resetLocals(locals_init, &init_stack, frame.init_height);
                frame_count -= 1;
                if (frame_count == 0) {
                    ended = true;
                    if (cursor.offset != body.len) return error.InvalidSectionPayload;
                    break;
                }
                for (frames[frame_count].signature.results) |result| try push(&stack, &height, result);
            },
            0x0c => {
                const depth = try cursor.readU32();
                const target = try controlTarget(&frames, frame_count, depth);
                try popLabelTypes(&stack, &height, target, frame);
                markUnreachable(&height, frame);
            },
            0x0d => {
                const depth = try cursor.readU32();
                const target = try controlTarget(&frames, frame_count, depth);
                try popExpected(&stack, &height, .i32, frame);
                try popLabelTypes(&stack, &height, target, frame);
                for (labelTypes(target)) |ty| try push(&stack, &height, ty);
            },
            0x0e => {
                const count_targets = try cursor.readU32();
                if (count_targets > MaxControlDepth) return error.InvalidSectionPayload;
                var depths: [MaxControlDepth]u32 = undefined;
                for (0..count_targets) |i| depths[i] = try cursor.readU32();
                const default_depth = try cursor.readU32();
                const default_target = try controlTarget(&frames, frame_count, default_depth);
                for (depths[0..count_targets]) |depth| {
                    const target = try controlTarget(&frames, frame_count, depth);
                    if (!sameTypes(labelTypes(target), labelTypes(default_target))) return error.TypeMismatch;
                }
                try popExpected(&stack, &height, .i32, frame);
                try popLabelTypes(&stack, &height, default_target, frame);
                markUnreachable(&height, frame);
            },
            0x0f => {
                try popLabelTypes(&stack, &height, &frames[0], frame);
                markUnreachable(&height, frame);
            },
            0x1f => {
                const signature = try readBlockType(allocator, &cursor, types);
                try validateTryTableCatches(&cursor, &frames, frame_count, types, tag_types);
                try enterControl(&stack, &height, &frames, &frame_count, signature, .try_table, frame, init_stack.items.len);
            },
            0x08 => {
                const tag_index = try cursor.readU32();
                if (tag_index >= tag_types.len) return error.InvalidSectionPayload;
                const tag_type = try functionType(types, tag_types[tag_index]);
                var i = tag_type.params.len;
                while (i > 0) {
                    i -= 1;
                    try popExpected(&stack, &height, tag_type.params[i], frame);
                }
                markUnreachable(&height, frame);
            },
            0x0a => {
                try popExpected(&stack, &height, .exnref, frame);
                markUnreachable(&height, frame);
            },
            0x10 => {
                const callee = try cursor.readU32();
                if (callee >= function_types.len) return error.InvalidFunctionIndex;
                const callee_type = try functionType(types, function_types[callee]);
                var i = callee_type.params.len;
                while (i > 0) {
                    i -= 1;
                    try popExpected(&stack, &height, callee_type.params[i], frame);
                }
                for (callee_type.results) |result| try push(&stack, &height, result);
            },
            0x11, 0x13 => {
                const type_index = try cursor.readU32();
                const table_index = try cursor.readU32();
                if (type_index >= types.len) return error.InvalidTypeIndex;
                if (table_index >= tables.len) return error.InvalidTableIndex;
                if (!valueTypeAssignable(tables[table_index].element_type, .funcref, types)) return error.TypeMismatch;
                try popExpected(&stack, &height, tables[table_index].index_type, frame);
                const callee_type = try functionType(types, type_index);
                var i = callee_type.params.len;
                while (i > 0) {
                    i -= 1;
                    try popExpected(&stack, &height, callee_type.params[i], frame);
                }
                if (opcode == 0x13) {
                    try ensureTailResults(callee_type, frames[0].signature, types);
                    markUnreachable(&height, frame);
                } else {
                    for (callee_type.results) |result| try push(&stack, &height, result);
                }
            },
            0x12 => {
                const callee = try cursor.readU32();
                if (callee >= function_types.len) return error.InvalidFunctionIndex;
                const callee_type = try functionType(types, function_types[callee]);
                var i = callee_type.params.len;
                while (i > 0) {
                    i -= 1;
                    try popExpected(&stack, &height, callee_type.params[i], frame);
                }
                try ensureTailResults(callee_type, frames[0].signature, types);
                markUnreachable(&height, frame);
            },
            0x14, 0x15 => {
                const type_index = try cursor.readU32();
                if (type_index >= types.len) return error.InvalidTypeIndex;
                const callee_type = try functionType(types, type_index);
                try popExpected(&stack, &height, concreteRef(type_index, true), frame);
                var i = callee_type.params.len;
                while (i > 0) {
                    i -= 1;
                    try popExpected(&stack, &height, callee_type.params[i], frame);
                }
                if (opcode == 0x15) {
                    try ensureTailResults(callee_type, frames[0].signature, types);
                    markUnreachable(&height, frame);
                } else {
                    for (callee_type.results) |result| try push(&stack, &height, result);
                }
            },
            0x1a => _ = try popAny(&stack, &height, frame),
            0x1b => {
                try popExpected(&stack, &height, .i32, frame);
                const right = try popAny(&stack, &height, frame);
                const left = try popAny(&stack, &height, frame);
                if (!isNumericOrVector(left) or !isNumericOrVector(right)) return error.TypeMismatch;
                if (left != .bot and right != .bot and !valueTypeEql(left, right)) return error.TypeMismatch;
                try push(&stack, &height, if (left == .bot) right else left);
            },
            0x1c => {
                const count_types = try cursor.readU32();
                if (count_types != 1) return error.UnsupportedFeature;
                const selected_type = try readValueType(&cursor);
                try validateValueTypeIndex(selected_type, types);
                try popExpected(&stack, &height, .i32, frame);
                try popExpected(&stack, &height, selected_type, frame);
                try popExpected(&stack, &height, selected_type, frame);
                try push(&stack, &height, selected_type);
            },
            0x20, 0x21, 0x22 => {
                const index = try cursor.readU32();
                if (index >= locals.items.len) return error.InvalidLocalIndex;
                const local_type = locals.items[index];
                if (opcode == 0x20) {
                    if (!locals_init[index]) return error.InvalidLocalIndex;
                    try push(&stack, &height, local_type);
                } else {
                    try popExpected(&stack, &height, local_type, frame);
                    try setLocal(allocator, locals_init, &init_stack, index);
                    if (opcode == 0x22) try push(&stack, &height, local_type);
                }
            },
            0x25, 0x26 => {
                const table_index = try cursor.readU32();
                if (table_index >= tables.len) return error.InvalidTableIndex;
                if (opcode == 0x25) {
                    try popExpected(&stack, &height, tables[table_index].index_type, frame);
                    try push(&stack, &height, tables[table_index].element_type);
                } else {
                    try popExpected(&stack, &height, tables[table_index].element_type, frame);
                    try popExpected(&stack, &height, tables[table_index].index_type, frame);
                }
            },
            0x23, 0x24 => {
                const index = try cursor.readU32();
                if (index >= globals.len) return error.InvalidGlobalIndex;
                const global = globals[index];
                if (opcode == 0x23) {
                    try push(&stack, &height, global.value_type);
                } else {
                    if (!global.mutable) return error.ImmutableGlobal;
                    try popExpected(&stack, &height, global.value_type, frame);
                }
            },
            0x28...0x35, 0x36...0x3e => {
                const address_type = (try readMemArg(&cursor, memories, opcode)).address_type;
                if (opcode <= 0x35) {
                    try popExpected(&stack, &height, address_type, frame);
                    try push(&stack, &height, loadType(opcode));
                } else {
                    try popExpected(&stack, &height, storeType(opcode), frame);
                    try popExpected(&stack, &height, address_type, frame);
                }
            },
            0x3f => {
                const memory_index = try cursor.readU32();
                if (memory_index >= memories.len) return error.InvalidMemoryIndex;
                try push(&stack, &height, memories[memory_index].address_type);
            },
            0x40 => {
                const memory_index = try cursor.readU32();
                if (memory_index >= memories.len) return error.InvalidMemoryIndex;
                const address_type = memories[memory_index].address_type;
                try popExpected(&stack, &height, address_type, frame);
                try push(&stack, &height, address_type);
            },
            0x41 => {
                _ = try cursor.signed(32);
                try push(&stack, &height, .i32);
            },
            0x42 => {
                _ = try cursor.signed(64);
                try push(&stack, &height, .i64);
            },
            0x43 => {
                _ = try cursor.take(4);
                try push(&stack, &height, .f32);
            },
            0x44 => {
                _ = try cursor.take(8);
                try push(&stack, &height, .f64);
            },
            0x45 => try unary(&stack, &height, .i32, .i32, frame),
            0x46...0x4f => try binary(&stack, &height, .i32, .i32, frame),
            0x50 => try unary(&stack, &height, .i64, .i32, frame),
            0x51...0x5a => try binary(&stack, &height, .i64, .i32, frame),
            0x5b...0x60 => try binary(&stack, &height, .f32, .i32, frame),
            0x61...0x66 => try binary(&stack, &height, .f64, .i32, frame),
            0x67...0x69 => try unary(&stack, &height, .i32, .i32, frame),
            0x6a...0x78 => try binary(&stack, &height, .i32, .i32, frame),
            0x79...0x7b => try unary(&stack, &height, .i64, .i64, frame),
            0x7c...0x8a => try binary(&stack, &height, .i64, .i64, frame),
            0x8b...0x91 => try unary(&stack, &height, .f32, .f32, frame),
            0x92...0x98 => try binary(&stack, &height, .f32, .f32, frame),
            0x99...0x9f => try unary(&stack, &height, .f64, .f64, frame),
            0xa0...0xa6 => try binary(&stack, &height, .f64, .f64, frame),
            0xa7...0xbf => try convert(&stack, &height, opcode, frame),
            0xc0...0xc4 => try signExtend(&stack, &height, opcode, frame),
            0xd0 => {
                const heap_type = try readHeapType(&cursor);
                try validateHeapTypeIndex(heap_type, types);
                const ref_type = try valueTypeFromHeap(heap_type, true);
                try push(&stack, &height, ref_type);
            },
            0xd1 => {
                _ = try popAnyReference(&stack, &height, frame);
                try push(&stack, &height, .i32);
            },
            0xd2 => {
                const function_index = try cursor.readU32();
                if (function_index >= function_types.len) return error.InvalidFunctionIndex;
                if (function_index >= declared_functions.len or !declared_functions[function_index]) return error.UndeclaredFunctionReference;
                try push(&stack, &height, concreteRef(function_types[function_index], false));
            },
            0xd3 => {
                try popExpected(&stack, &height, abstractRef(.eq, true), frame);
                try popExpected(&stack, &height, abstractRef(.eq, true), frame);
                try push(&stack, &height, .i32);
            },
            0xd4 => {
                const reference = try popAnyReference(&stack, &height, frame);
                try push(&stack, &height, nonNullReference(reference));
            },
            0xd5, 0xd6 => {
                const depth = try cursor.readU32();
                const target = try controlTarget(&frames, frame_count, depth);
                const nullable_ref = try popAnyReference(&stack, &height, frame) orelse abstractRef(.any, true);
                const non_null_ref = nonNullReference(nullable_ref);
                if (opcode == 0xd5) {
                    try branchOnReference(&stack, &height, target, frame, null, non_null_ref);
                } else {
                    try branchOnReference(&stack, &height, target, frame, non_null_ref, null);
                }
            },
            0xfc => try validateBulkInstruction(&cursor, &stack, &height, frame, types, memories, tables, element_types, data_count),
            0xfd => try validateSimdInstruction(&cursor, &stack, &height, frame, memories),
            0xfb => try validateGcInstruction(&cursor, &stack, &height, frame, &frames, frame_count, types, element_types, data_count),
            0xfe => try validateAtomicInstruction(&cursor, &stack, &height, frame, memories),
            else => return error.UnsupportedInstruction,
        }
    }
    if (!ended) return error.MissingEnd;
}

fn push(stack: *[MaxStackValues]ValueType, height: *usize, value: ValueType) Error!void {
    if (height.* >= stack.len) return error.StackOverflow;
    stack[height.*] = value;
    height.* += 1;
}

fn popAny(stack: *[MaxStackValues]ValueType, height: *usize, frame: *ControlFrame) Error!ValueType {
    if (height.* <= frame.height) {
        // Unreachable makes the frame polymorphic at its own height, so a nested
        // block must not consume values that belong to the parent frame.
        if (height.* == frame.height and frame.unreachable_state) return .bot;
        return error.StackUnderflow;
    }
    height.* -= 1;
    return stack[height.*];
}

fn popExpected(stack: *[MaxStackValues]ValueType, height: *usize, expected: ValueType, frame: *ControlFrame) Error!void {
    if (height.* == frame.height and frame.unreachable_state) return;
    if (!valueTypeAssignable(try popAny(stack, height, frame), expected, frame.types)) return error.TypeMismatch;
}

fn unary(stack: *[MaxStackValues]ValueType, height: *usize, input: ValueType, output: ValueType, frame: *ControlFrame) Error!void {
    try popExpected(stack, height, input, frame);
    try push(stack, height, output);
}

fn binary(stack: *[MaxStackValues]ValueType, height: *usize, input: ValueType, output: ValueType, frame: *ControlFrame) Error!void {
    try popExpected(stack, height, input, frame);
    try popExpected(stack, height, input, frame);
    try push(stack, height, output);
}

fn convert(stack: *[MaxStackValues]ValueType, height: *usize, opcode: u8, frame: *ControlFrame) Error!void {
    const input: ValueType = switch (opcode) {
        0xa7, 0xac, 0xad, 0xb2, 0xb3, 0xbc, 0xbe => .i32,
        0xa8, 0xa9, 0xae, 0xaf, 0xb6, 0xbd => .f32,
        0xaa, 0xab, 0xb0, 0xb1, 0xb7, 0xb8, 0xbf => .f64,
        0xb4, 0xb5, 0xb9, 0xba => .i64,
        0xbb => .f32,
        else => return error.UnsupportedInstruction,
    };
    const output: ValueType = switch (opcode) {
        0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xbc => .i32,
        0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xbd => .i64,
        0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xbe => .f32,
        0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbf => .f64,
        else => return error.UnsupportedInstruction,
    };
    try unary(stack, height, input, output, frame);
}

fn signExtend(stack: *[MaxStackValues]ValueType, height: *usize, opcode: u8, frame: *ControlFrame) Error!void {
    const ty: ValueType = if (opcode <= 0xc1) .i32 else .i64;
    try unary(stack, height, ty, ty, frame);
}

fn readBlockType(allocator: std.mem.Allocator, cursor: *Cursor, types: []const TypeDef) Error!FuncType {
    const encoded = try cursor.signed(33);
    if (encoded == -64) return .{}; // empty block type (0x40)
    if (encoded < 0) {
        const value_type: ValueType = switch (encoded) {
            -5 => .v128,
            -1 => .i32,
            -2 => .i64,
            -3 => .f32,
            -4 => .f64,
            -16 => .funcref,
            -17 => .externref,
            -23 => .exnref,
            -18 => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .any } } },
            -19 => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .eq } } },
            -20 => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .i31 } } },
            -21 => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .structure } } },
            -22 => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .array } } },
            -15 => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .none } } },
            -14 => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .noextern } } },
            -13 => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .nofunc } } },
            -12 => .{ .gc_ref = .{ .nullable = true, .heap = .{ .abstract = .noexn } } },
            -29 => blk: {
                const heap = try readHeapType(cursor);
                if (heap == .exact_index) return error.UnsupportedValueType;
                try validateHeapTypeIndex(heap, types);
                break :blk .{ .gc_ref = .{ .nullable = true, .heap = heap } };
            },
            -28 => blk: {
                const heap = try readHeapType(cursor);
                if (heap == .exact_index) return error.UnsupportedValueType;
                try validateHeapTypeIndex(heap, types);
                break :blk .{ .gc_ref = .{ .nullable = false, .heap = heap } };
            },
            else => return error.UnsupportedValueType,
        };
        var result = FuncType{};
        const result_types = try allocator.alloc(ValueType, 1);
        result_types[0] = value_type;
        result.results = result_types;
        return result;
    }
    const type_index: usize = @intCast(encoded);
    return functionType(types, @intCast(type_index));
}

fn valueTypeFromHeap(heap: HeapType, nullable: bool) Error!ValueType {
    if (nullable) switch (heap) {
        .abstract => |abstract| switch (abstract) {
            .func => return .funcref,
            .external => return .externref,
            .exn => return .exnref,
            else => {},
        },
        .type_index => {},
        .exact_index => {},
    };
    return .{ .gc_ref = .{ .nullable = nullable, .heap = heap } };
}

fn enterControl(
    stack: *[MaxStackValues]ValueType,
    height: *usize,
    frames: *[MaxControlDepth]ControlFrame,
    frame_count: *usize,
    signature: FuncType,
    kind: ControlKind,
    parent: *ControlFrame,
    init_height: usize,
) Error!void {
    if (frame_count.* >= frames.len) return error.StackOverflow;
    var i = signature.params.len;
    while (i > 0) {
        i -= 1;
        try popExpected(stack, height, signature.params[i], parent);
    }
    const base = height.*;
    for (signature.params) |param| try push(stack, height, param);
    frames[frame_count.*] = .{ .kind = kind, .height = base, .init_height = init_height, .signature = signature, .types = parent.types };
    frame_count.* += 1;
}

fn finishArm(stack: *[MaxStackValues]ValueType, height: *usize, frame: *ControlFrame) Error!void {
    var i = frame.signature.results.len;
    while (i > 0) {
        i -= 1;
        try popExpected(stack, height, frame.signature.results[i], frame);
    }
    if (height.* != frame.height) return error.TypeMismatch;
}

fn labelTypes(frame: *const ControlFrame) []const ValueType {
    if (frame.kind == .loop) return frame.signature.params;
    return frame.signature.results;
}

fn controlTarget(frames: *[MaxControlDepth]ControlFrame, frame_count: usize, depth: u32) Error!*ControlFrame {
    if (depth >= frame_count) return error.InvalidSectionPayload;
    return &frames[frame_count - 1 - depth];
}

fn branchOnReference(
    stack: *[MaxStackValues]ValueType,
    height: *usize,
    target: *ControlFrame,
    current: *ControlFrame,
    branch_reference: ?ValueType,
    fallthrough_reference: ?ValueType,
) Error!void {
    const labels = labelTypes(target);
    const prefix_count = if (branch_reference != null) blk: {
        if (labels.len == 0) return error.TypeMismatch;
        if (!valueTypeAssignable(branch_reference.?, labels[labels.len - 1], current.types)) return error.TypeMismatch;
        break :blk labels.len - 1;
    } else labels.len;
    var i = prefix_count;
    while (i > 0) {
        i -= 1;
        try popExpected(stack, height, labels[i], current);
    }
    for (labels[0..prefix_count]) |label_type| try push(stack, height, label_type);
    if (fallthrough_reference) |reference| try push(stack, height, reference);
}

fn referenceDifference(from: ValueType, to: ValueType) ValueType {
    const from_ref = referenceType(from).?;
    const to_ref = referenceType(to).?;
    return .{ .gc_ref = .{ .nullable = if (to_ref.nullable) false else from_ref.nullable, .heap = from_ref.heap } };
}

fn validateTryTableCatches(
    cursor: *Cursor,
    frames: *[MaxControlDepth]ControlFrame,
    frame_count: usize,
    types: []const TypeDef,
    tag_types: []const u32,
) Error!void {
    const catch_count = try cursor.readU32();
    if (catch_count > 10_000) return error.InvalidSectionPayload;
    var catch_all_seen = false;
    for (0..catch_count) |_| {
        const kind = try cursor.byte();
        if (catch_all_seen) return error.InvalidSectionPayload;
        var expected: [MaxTypeValues + 1]ValueType = undefined;
        var expected_count: usize = 0;
        var label_depth: u32 = undefined;
        switch (kind) {
            0x00, 0x01 => {
                const tag_index = try cursor.readU32();
                if (tag_index >= tag_types.len) return error.InvalidSectionPayload;
                const tag_type = try functionType(types, tag_types[tag_index]);
                for (tag_type.params) |param| {
                    expected[expected_count] = param;
                    expected_count += 1;
                }
                if (kind == 0x01) {
                    expected[expected_count] = abstractRef(.exn, false);
                    expected_count += 1;
                }
                label_depth = try cursor.readU32();
            },
            0x02, 0x03 => {
                catch_all_seen = true;
                if (kind == 0x03) {
                    expected[0] = abstractRef(.exn, false);
                    expected_count = 1;
                }
                label_depth = try cursor.readU32();
            },
            else => return error.InvalidSectionPayload,
        }
        const target = try controlTarget(frames, frame_count, label_depth);
        const target_types = labelTypes(target);
        if (expected_count != target_types.len) return error.TypeMismatch;
        for (expected[0..expected_count], target_types) |actual, target_type| {
            if (!valueTypeAssignable(actual, target_type, types)) return error.TypeMismatch;
        }
    }
}

fn popLabelTypes(stack: *[MaxStackValues]ValueType, height: *usize, target: *ControlFrame, frame: *ControlFrame) Error!void {
    const types_for_label = labelTypes(target);
    var i = types_for_label.len;
    while (i > 0) {
        i -= 1;
        try popExpected(stack, height, types_for_label[i], frame);
    }
}

fn markUnreachable(height: *usize, frame: *ControlFrame) void {
    height.* = frame.height;
    frame.unreachable_state = true;
}

fn sameTypes(left: []const ValueType, right: []const ValueType) bool {
    if (left.len != right.len) return false;
    for (left, right) |a, b| if (!valueTypeEql(a, b)) return false;
    return true;
}

fn valueTypeEql(left: ValueType, right: ValueType) bool {
    if (left == .bot or right == .bot) return left == .bot and right == .bot;
    if (referenceType(left)) |left_ref| {
        if (referenceType(right)) |right_ref| {
            return left_ref.nullable == right_ref.nullable and heapTypeEql(left_ref.heap, right_ref.heap);
        }
        return false;
    }
    if (referenceType(right) != null) return false;
    if (std.meta.activeTag(left) != std.meta.activeTag(right)) return false;
    return true;
}

fn heapTypeEql(left: HeapType, right: HeapType) bool {
    if (std.meta.activeTag(left) != std.meta.activeTag(right)) return false;
    return switch (left) {
        .abstract => |a| a == right.abstract,
        .type_index => |a| a == right.type_index,
        .exact_index => |a| a == right.exact_index,
    };
}

fn valueTypeAssignable(actual: ValueType, expected: ValueType, types: []const TypeDef) bool {
    if (actual == .bot or expected == .bot) return true;
    if (referenceType(actual)) |actual_ref| {
        if (referenceType(expected)) |expected_ref| {
            if (actual_ref.nullable and !expected_ref.nullable) return false;
            return heapTypeAssignable(actual_ref.heap, expected_ref.heap, types);
        }
        return false;
    }
    if (referenceType(expected) != null) return false;
    return valueTypeEql(actual, expected);
}

fn referenceType(value_type: ValueType) ?GcRefType {
    return switch (value_type) {
        .gc_ref => |reference| reference,
        .funcref => .{ .nullable = true, .heap = .{ .abstract = .func } },
        .externref => .{ .nullable = true, .heap = .{ .abstract = .external } },
        .exnref => .{ .nullable = true, .heap = .{ .abstract = .exn } },
        else => null,
    };
}

fn heapTypeAssignable(actual: HeapType, expected: HeapType, types: []const TypeDef) bool {
    switch (expected) {
        .type_index => |expected_index| switch (actual) {
            .type_index => |actual_index| return isTypeIndexSubtype(actual_index, expected_index, types),
            .exact_index => |actual_index| return isTypeIndexSubtype(actual_index, expected_index, types),
            .abstract => return false,
        },
        .exact_index => |expected_index| switch (actual) {
            .exact_index => |actual_index| return actual_index == expected_index,
            .type_index, .abstract => return false,
        },
        .abstract => |expected_abstract| switch (actual) {
            .type_index, .exact_index => |actual_index| {
                if (actual_index >= types.len) return false;
                const actual_abstract: AbstractHeapType = switch (std.meta.activeTag(types[actual_index].composite)) {
                    .function => .func,
                    .structure => .structure,
                    .array => .array,
                };
                return abstractHeapSubtype(actual_abstract, expected_abstract);
            },
            .abstract => |actual_abstract| return abstractHeapSubtype(actual_abstract, expected_abstract),
        },
    }
}

fn isTypeIndexSubtype(actual: u32, expected: u32, types: []const TypeDef) bool {
    var budget: usize = 100_000;
    return isTypeIndexSubtypeDepth(actual, expected, types, 0, &budget);
}

fn isTypeIndexSubtypeDepth(actual: u32, expected: u32, types: []const TypeDef, depth: u8, budget: *usize) bool {
    if (actual >= types.len or expected >= types.len) return false;
    if (actual == expected) return true;
    if (depth >= 63 or budget.* == 0) return false;
    budget.* -= 1;
    for (types[actual].supertypes) |parent| {
        if (isTypeIndexSubtypeDepth(parent, expected, types, depth + 1, budget)) return true;
    }
    return false;
}

fn abstractHeapSubtype(actual: AbstractHeapType, expected: AbstractHeapType) bool {
    if (actual == expected) return true;
    return switch (actual) {
        .structure, .array, .i31 => expected == .eq or expected == .any,
        .eq => expected == .any,
        .none => expected == .eq or expected == .structure or expected == .array or expected == .i31 or expected == .any,
        .nofunc => expected == .func,
        .noextern => expected == .external,
        .noexn => expected == .exn,
        else => false,
    };
}

fn validateBulkInstruction(
    cursor: *Cursor,
    stack: *[MaxStackValues]ValueType,
    height: *usize,
    frame: *ControlFrame,
    types: []const TypeDef,
    memories: []const MemoryType,
    tables: []const TableType,
    element_types: []const ValueType,
    data_count: ?u32,
) Error!void {
    const subopcode = try cursor.readU32();
    switch (subopcode) {
        0 => try unary(stack, height, .f32, .i32, frame),
        1 => try unary(stack, height, .f32, .i32, frame),
        2 => try unary(stack, height, .f64, .i32, frame),
        3 => try unary(stack, height, .f64, .i32, frame),
        4 => try unary(stack, height, .f32, .i64, frame),
        5 => try unary(stack, height, .f32, .i64, frame),
        6 => try unary(stack, height, .f64, .i64, frame),
        7 => try unary(stack, height, .f64, .i64, frame),
        8 => {
            const data_index = try cursor.readU32();
            const memory_index = try cursor.readU32();
            try requireDataSegment(data_count, data_index);
            if (memory_index >= memories.len) return error.InvalidMemoryIndex;
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, memories[memory_index].address_type, frame);
        },
        9 => try requireDataSegment(data_count, try cursor.readU32()),
        10 => {
            const destination = try cursor.readU32();
            const source = try cursor.readU32();
            if (destination >= memories.len or source >= memories.len) return error.InvalidMemoryIndex;
            const destination_type = memories[destination].address_type;
            const source_type = memories[source].address_type;
            const length_type: ValueType = if (source_type == .i32) .i32 else destination_type;
            try popExpected(stack, height, length_type, frame);
            try popExpected(stack, height, memories[source].address_type, frame);
            try popExpected(stack, height, destination_type, frame);
        },
        11 => {
            const memory_index = try cursor.readU32();
            if (memory_index >= memories.len) return error.InvalidMemoryIndex;
            try popExpected(stack, height, memories[memory_index].address_type, frame);
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, memories[memory_index].address_type, frame);
        },
        12 => {
            const element_index = try cursor.readU32();
            const table_index = try cursor.readU32();
            if (element_index >= element_types.len) return error.InvalidElementIndex;
            if (table_index >= tables.len) return error.InvalidTableIndex;
            if (!valueTypeAssignable(element_types[element_index], tables[table_index].element_type, types)) return error.TypeMismatch;
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, tables[table_index].index_type, frame);
        },
        13 => {
            if (try cursor.readU32() >= element_types.len) return error.InvalidElementIndex;
        },
        14 => {
            const destination = try cursor.readU32();
            const source = try cursor.readU32();
            if (destination >= tables.len or source >= tables.len) return error.InvalidTableIndex;
            if (!valueTypeAssignable(tables[source].element_type, tables[destination].element_type, types)) return error.TypeMismatch;
            const length_type: ValueType = if (tables[source].index_type == .i32) .i32 else tables[destination].index_type;
            try popExpected(stack, height, length_type, frame);
            try popExpected(stack, height, tables[source].index_type, frame);
            try popExpected(stack, height, tables[destination].index_type, frame);
        },
        15 => {
            const table_index = try cursor.readU32();
            if (table_index >= tables.len) return error.InvalidTableIndex;
            try popExpected(stack, height, tables[table_index].index_type, frame);
            try popExpected(stack, height, tables[table_index].element_type, frame);
            try push(stack, height, tables[table_index].index_type);
        },
        16 => {
            const table_index = try cursor.readU32();
            if (table_index >= tables.len) return error.InvalidTableIndex;
            try push(stack, height, tables[table_index].index_type);
        },
        17 => {
            const table_index = try cursor.readU32();
            if (table_index >= tables.len) return error.InvalidTableIndex;
            try popExpected(stack, height, tables[table_index].index_type, frame);
            try popExpected(stack, height, tables[table_index].element_type, frame);
            try popExpected(stack, height, tables[table_index].index_type, frame);
        },
        else => return error.UnsupportedInstruction,
    }
}

fn requireDataSegment(data_count: ?u32, index: u32) Error!void {
    const count = data_count orelse return error.InvalidDataIndex;
    if (index >= count) return error.InvalidDataIndex;
}

fn validateSimdInstruction(
    cursor: *Cursor,
    stack: *[MaxStackValues]ValueType,
    height: *usize,
    frame: *ControlFrame,
    memories: []const MemoryType,
) Error!void {
    const op = try cursor.readU32();
    switch (op) {
        0x00...0x0a => {
            const address_type = (try readMemArgWithMax(cursor, memories, simdLoadAlignment(op))).address_type;
            try popExpected(stack, height, address_type, frame);
            try push(stack, height, .v128);
        },
        0x0b => {
            const address_type = (try readMemArgWithMax(cursor, memories, 4)).address_type;
            try popExpected(stack, height, .v128, frame);
            try popExpected(stack, height, address_type, frame);
        },
        0x0c => {
            _ = try cursor.take(16);
            try push(stack, height, .v128);
        },
        0x0d => {
            const lanes = try cursor.take(16);
            for (lanes) |lane| if (lane >= 32) return error.InvalidSectionPayload;
            try vectorBinary(stack, height, frame);
        },
        0x0e => try vectorBinary(stack, height, frame),
        0x0f...0x14 => {
            const scalar: ValueType = switch (op) {
                0x0f...0x11 => .i32,
                0x12 => .i64,
                0x13 => .f32,
                else => .f64,
            };
            try unary(stack, height, scalar, .v128, frame);
        },
        0x15...0x22 => {
            const lanes: u8 = switch (op) {
                0x15...0x17 => 16,
                0x18...0x1a => 8,
                0x1b...0x1c => 4,
                0x1d...0x1e => 2,
                0x1f...0x20 => 4,
                else => 2,
            };
            const lane = try cursor.byte();
            if (lane >= lanes) return error.InvalidSectionPayload;
            if (isSimdExtract(op)) {
                try popExpected(stack, height, .v128, frame);
                try push(stack, height, simdLaneScalar(op));
            } else {
                try popExpected(stack, height, simdLaneScalar(op), frame);
                try popExpected(stack, height, .v128, frame);
                try push(stack, height, .v128);
            }
        },
        0x23...0x4c => try vectorBinary(stack, height, frame),
        0x4d => try vectorUnary(stack, height, frame),
        0x4e...0x51 => try vectorBinary(stack, height, frame),
        0x52 => try vectorTernary(stack, height, frame),
        0x53 => try unary(stack, height, .v128, .i32, frame),
        0x54...0x5b => {
            const lane_width: u32 = switch (op) {
                0x54, 0x58 => 0,
                0x55, 0x59 => 1,
                0x56, 0x5a => 2,
                else => 3,
            };
            const address_type = (try readMemArgWithMax(cursor, memories, lane_width)).address_type;
            const lane = try cursor.byte();
            const lanes = @as(u8, 16) >> @as(u3, @intCast(lane_width));
            if (lane >= lanes) return error.InvalidSectionPayload;
            try popExpected(stack, height, address_type, frame);
            try popExpected(stack, height, .v128, frame);
            if (op <= 0x57) try push(stack, height, .v128);
        },
        0x5c => {
            const address_type = (try readMemArgWithMax(cursor, memories, 2)).address_type;
            try popExpected(stack, height, address_type, frame);
            try push(stack, height, .v128);
        },
        0x5d => {
            const address_type = (try readMemArgWithMax(cursor, memories, 3)).address_type;
            try popExpected(stack, height, address_type, frame);
            try push(stack, height, .v128);
        },
        0x5e, 0x5f => try vectorUnary(stack, height, frame),
        0x60...0x62, 0x67...0x6a, 0x74, 0x75, 0x7a, 0x80, 0x81, 0x87...0x8a, 0x94, 0xa0, 0xa1, 0xa7...0xaa, 0xc0, 0xc1, 0xc7...0xca, 0xe0, 0xe1, 0xe3, 0xf8...0xff, 0x101...0x104 => try vectorUnary(stack, height, frame),
        0x63, 0x64, 0x83, 0x84, 0xa3, 0xa4, 0xc3, 0xc4 => try unary(stack, height, .v128, .i32, frame),
        0x65, 0x66, 0x6e...0x73, 0x76...0x79, 0x7b...0x7f, 0x82, 0x85, 0x86, 0x8e...0x93, 0x95...0x99, 0x9b...0x9f, 0xae, 0xb1, 0xb5...0xba, 0xbc...0xbf, 0xce, 0xd1, 0xd5...0xdf, 0xe4...0xf7, 0x100, 0x111, 0x112 => try vectorBinary(stack, height, frame),
        0x6b...0x6d, 0x8b...0x8d, 0xab...0xad, 0xcb...0xcd => {
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, .v128, frame);
            try push(stack, height, .v128);
        },
        0x109...0x10c => try vectorTernary(stack, height, frame),
        0x105...0x108, 0x113 => try vectorTernary(stack, height, frame),
        else => return error.UnsupportedInstruction,
    }
}

fn simdLoadAlignment(op: u32) u32 {
    return switch (op) {
        0x00 => 4,
        0x01...0x06 => 3,
        0x07 => 0,
        0x08 => 1,
        0x09 => 2,
        else => 3,
    };
}

fn isSimdExtract(op: u32) bool {
    return op == 0x15 or op == 0x16 or op == 0x18 or op == 0x19 or op == 0x1b or op == 0x1d or op == 0x1f or op == 0x21;
}

fn simdLaneScalar(op: u32) ValueType {
    return switch (op) {
        0x15...0x19, 0x1b...0x1c => .i32,
        0x1d...0x1e => .i64,
        0x1f...0x20 => .f32,
        0x21...0x22 => .f64,
        else => .i32,
    };
}

fn vectorUnary(stack: *[MaxStackValues]ValueType, height: *usize, frame: *ControlFrame) Error!void {
    try unary(stack, height, .v128, .v128, frame);
}

fn vectorBinary(stack: *[MaxStackValues]ValueType, height: *usize, frame: *ControlFrame) Error!void {
    try binary(stack, height, .v128, .v128, frame);
}

fn vectorTernary(stack: *[MaxStackValues]ValueType, height: *usize, frame: *ControlFrame) Error!void {
    try popExpected(stack, height, .v128, frame);
    try popExpected(stack, height, .v128, frame);
    try popExpected(stack, height, .v128, frame);
    try push(stack, height, .v128);
}

fn validateAtomicInstruction(
    cursor: *Cursor,
    stack: *[MaxStackValues]ValueType,
    height: *usize,
    frame: *ControlFrame,
    memories: []const MemoryType,
) Error!void {
    const op = try cursor.readU32();
    switch (op) {
        0x00 => {
            const memarg = try readMemArgWithMax(cursor, memories, 2);
            try requireAtomicMemory(memarg, 2);
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, memarg.address_type, frame);
            try push(stack, height, .i32);
        },
        0x01 => {
            const memarg = try readMemArgWithMax(cursor, memories, 2);
            try requireAtomicMemory(memarg, 2);
            try popExpected(stack, height, .i64, frame);
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, memarg.address_type, frame);
            try push(stack, height, .i32);
        },
        0x02 => {
            const memarg = try readMemArgWithMax(cursor, memories, 3);
            try requireAtomicMemory(memarg, 3);
            try popExpected(stack, height, .i64, frame);
            try popExpected(stack, height, .i64, frame);
            try popExpected(stack, height, memarg.address_type, frame);
            try push(stack, height, .i32);
        },
        0x03 => if (try cursor.byte() != 0) return error.InvalidSectionPayload,
        0x04 => return error.UnsupportedFeature, // acquire-release atomics is outside Core 3.0's feature set
        0x10...0x16 => {
            const ty = atomicValueType(op);
            const alignment = atomicAlignment(op);
            const memarg = try readMemArgWithMax(cursor, memories, alignment);
            try requireAtomicMemory(memarg, alignment);
            try popExpected(stack, height, memarg.address_type, frame);
            try push(stack, height, ty);
        },
        0x17...0x1d => {
            const ty = atomicValueType(op);
            const alignment = atomicAlignment(op);
            const memarg = try readMemArgWithMax(cursor, memories, alignment);
            try requireAtomicMemory(memarg, alignment);
            try popExpected(stack, height, ty, frame);
            try popExpected(stack, height, memarg.address_type, frame);
        },
        0x1e...0x4e => {
            const ty = atomicValueType(op);
            const alignment = atomicAlignment(op);
            const memarg = try readMemArgWithMax(cursor, memories, alignment);
            try requireAtomicMemory(memarg, alignment);
            if (op >= 0x48) try popExpected(stack, height, ty, frame);
            try popExpected(stack, height, ty, frame);
            try popExpected(stack, height, memarg.address_type, frame);
            try push(stack, height, ty);
        },
        else => return error.UnsupportedInstruction,
    }
}

fn requireAtomicMemory(memarg: MemoryArgument, natural_alignment: u32) Error!void {
    if (!memarg.shared) return error.AtomicRequiresSharedMemory;
    if (memarg.alignment != natural_alignment) return error.InvalidSectionPayload;
}

fn atomicValueType(op: u32) ValueType {
    return switch (op) {
        0x10,
        0x12,
        0x13,
        0x17,
        0x19,
        0x1a,
        0x1e,
        0x20,
        0x21,
        0x25,
        0x27,
        0x28,
        0x2c,
        0x2e,
        0x2f,
        0x33,
        0x35,
        0x36,
        0x3a,
        0x3c,
        0x3d,
        0x41,
        0x43,
        0x44,
        0x48,
        0x4a,
        0x4b,
        => .i32,
        else => .i64,
    };
}

fn atomicAlignment(op: u32) u32 {
    return switch (op) {
        0x10, 0x17, 0x1e, 0x25, 0x2c, 0x33, 0x3a, 0x41, 0x48 => 2,
        0x11, 0x18, 0x1f, 0x26, 0x2d, 0x34, 0x3b, 0x42, 0x49 => 3,
        0x12, 0x14, 0x19, 0x1b, 0x20, 0x22, 0x27, 0x29, 0x2e, 0x30, 0x35, 0x37, 0x3c, 0x3e, 0x43, 0x45, 0x4a, 0x4c => 0,
        0x13, 0x15, 0x1a, 0x1c, 0x21, 0x23, 0x28, 0x2a, 0x2f, 0x31, 0x36, 0x38, 0x3d, 0x3f, 0x44, 0x46, 0x4b, 0x4d => 1,
        0x16, 0x1d, 0x24, 0x2b, 0x32, 0x39, 0x40, 0x47, 0x4e => 2,
        else => 0,
    };
}

fn validateGcInstruction(
    cursor: *Cursor,
    stack: *[MaxStackValues]ValueType,
    height: *usize,
    frame: *ControlFrame,
    frames: *[MaxControlDepth]ControlFrame,
    frame_count: usize,
    types: []const TypeDef,
    element_types: []const ValueType,
    data_count: ?u32,
) Error!void {
    const op = try cursor.readU32();
    switch (op) {
        0x00 => {
            const index = try cursor.readU32();
            const fields = try structureFields(types, index);
            if (types[index].descriptor_index != null) return error.InvalidDescriptor;
            var i = fields.len;
            while (i > 0) {
                i -= 1;
                try popExpected(stack, height, storageValueType(fields[i].storage), frame);
            }
            try push(stack, height, concreteRef(index, false));
        },
        0x01 => {
            const index = try cursor.readU32();
            const fields = try structureFields(types, index);
            if (types[index].descriptor_index != null) return error.InvalidDescriptor;
            for (fields) |field| if (!isDefaultableStorage(field.storage)) return error.TypeMismatch;
            try push(stack, height, concreteRef(index, false));
        },
        0x02...0x04 => {
            const type_index = try cursor.readU32();
            const field_index = try cursor.readU32();
            const fields = try structureFields(types, type_index);
            if (field_index >= fields.len) return error.InvalidFieldIndex;
            const field = fields[field_index];
            const result_type = switch (op) {
                0x02 => switch (field.storage) {
                    .value => |value_type| value_type,
                    .i8, .i16 => return error.InvalidFieldIndex,
                },
                0x03, 0x04 => switch (field.storage) {
                    .i8, .i16 => .i32,
                    .value => return error.InvalidFieldIndex,
                },
                else => return error.InvalidFieldIndex,
            };
            try popExpected(stack, height, concreteRef(type_index, true), frame);
            try push(stack, height, result_type);
        },
        0x05 => {
            const type_index = try cursor.readU32();
            const field_index = try cursor.readU32();
            const fields = try structureFields(types, type_index);
            if (field_index >= fields.len) return error.InvalidFieldIndex;
            const field = fields[field_index];
            if (!field.mutable) return error.ImmutableGlobal;
            try popExpected(stack, height, storageValueType(field.storage), frame);
            try popExpected(stack, height, concreteRef(type_index, true), frame);
        },
        0x06, 0x07 => {
            const type_index = try cursor.readU32();
            const field = try arrayField(types, type_index);
            if (op == 0x07 and !isDefaultableStorage(field.storage)) return error.TypeMismatch;
            if (op == 0x06) try popExpected(stack, height, storageValueType(field.storage), frame);
            try popExpected(stack, height, .i32, frame);
            try push(stack, height, concreteRef(type_index, false));
        },
        0x08 => {
            const type_index = try cursor.readU32();
            const element_count_fixed = try cursor.readU32();
            const field = try arrayField(types, type_index);
            if (element_count_fixed > MaxStackValues) return error.StackUnderflow;
            var i = element_count_fixed;
            while (i > 0) {
                i -= 1;
                try popExpected(stack, height, storageValueType(field.storage), frame);
            }
            try push(stack, height, concreteRef(type_index, false));
        },
        0x09, 0x0a => {
            const type_index = try cursor.readU32();
            const segment_index = try cursor.readU32();
            const field = try arrayField(types, type_index);
            if (op == 0x09) {
                try requireDataSegment(data_count, segment_index);
                switch (field.storage) {
                    .i8, .i16 => {},
                    .value => return error.TypeMismatch,
                }
            } else {
                if (segment_index >= element_types.len) return error.InvalidElementIndex;
                if (field.storage != .value or !valueTypeAssignable(element_types[segment_index], field.storage.value, types)) return error.TypeMismatch;
            }
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, .i32, frame);
            try push(stack, height, concreteRef(type_index, false));
        },
        0x0b...0x0d => {
            const type_index = try cursor.readU32();
            const field = try arrayField(types, type_index);
            const result_type = switch (op) {
                0x0b => switch (field.storage) {
                    .value => |value_type| value_type,
                    .i8, .i16 => .i32,
                },
                0x0c, 0x0d => switch (field.storage) {
                    .i8, .i16 => .i32,
                    .value => return error.InvalidFieldIndex,
                },
                else => return error.InvalidFieldIndex,
            };
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, concreteRef(type_index, true), frame);
            try push(stack, height, result_type);
        },
        0x0e => {
            const type_index = try cursor.readU32();
            const field = try arrayField(types, type_index);
            if (!field.mutable) return error.ImmutableGlobal;
            try popExpected(stack, height, storageValueType(field.storage), frame);
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, concreteRef(type_index, true), frame);
        },
        0x0f => {
            try popExpected(stack, height, abstractRef(.array, true), frame);
            try push(stack, height, .i32);
        },
        0x10 => {
            const type_index = try cursor.readU32();
            const field = try arrayField(types, type_index);
            if (!field.mutable) return error.ImmutableGlobal;
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, storageValueType(field.storage), frame);
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, concreteRef(type_index, true), frame);
        },
        0x11 => {
            const dst_type = try cursor.readU32();
            const src_type = try cursor.readU32();
            const dst_field = try arrayField(types, dst_type);
            const src_field = try arrayField(types, src_type);
            if (!dst_field.mutable or !storageTypeAssignable(src_field.storage, dst_field.storage, types)) return error.TypeMismatch;
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, concreteRef(src_type, true), frame);
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, concreteRef(dst_type, true), frame);
        },
        0x12, 0x13 => {
            const type_index = try cursor.readU32();
            const segment_index = try cursor.readU32();
            const field = try arrayField(types, type_index);
            if (!field.mutable) return error.TypeMismatch;
            if (op == 0x12) {
                try requireDataSegment(data_count, segment_index);
                switch (field.storage) {
                    .i8, .i16 => {},
                    .value => return error.TypeMismatch,
                }
            } else {
                if (segment_index >= element_types.len) return error.InvalidElementIndex;
                switch (field.storage) {
                    .value => |value_type| {
                        if (!isReferenceType(value_type) or !valueTypeAssignable(element_types[segment_index], value_type, types)) return error.TypeMismatch;
                    },
                    .i8, .i16 => return error.TypeMismatch,
                }
            }
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, .i32, frame);
            try popExpected(stack, height, concreteRef(type_index, true), frame);
        },
        0x14, 0x15, 0x16, 0x17 => {
            const heap = try readHeapType(cursor);
            try validateHeapTypeIndex(heap, types);
            const nullable = op == 0x15 or op == 0x17;
            const cast_type = try valueTypeFromHeap(heap, nullable);
            try popExpected(stack, height, try topReferenceType(heap, types), frame);
            if (op == 0x14 or op == 0x15) {
                try push(stack, height, .i32);
            } else {
                try push(stack, height, cast_type);
            }
        },
        0x18, 0x19 => {
            const flags = try cursor.byte();
            if (flags > 3) return error.InvalidSectionPayload;
            const depth = try cursor.readU32();
            const from_heap = try readHeapType(cursor);
            const to_heap = try readHeapType(cursor);
            try validateHeapTypeIndex(from_heap, types);
            try validateHeapTypeIndex(to_heap, types);
            const from_ref = ValueType{ .gc_ref = .{ .nullable = flags & 1 != 0, .heap = from_heap } };
            const to_ref = ValueType{ .gc_ref = .{ .nullable = flags & 2 != 0, .heap = to_heap } };
            if (!valueTypeAssignable(to_ref, from_ref, types)) return error.TypeMismatch;
            const target = try controlTarget(frames, frame_count, depth);
            try popExpected(stack, height, from_ref, frame);
            const difference = referenceDifference(from_ref, to_ref);
            if (op == 0x18) {
                try branchOnReference(stack, height, target, frame, to_ref, difference);
            } else {
                try branchOnReference(stack, height, target, frame, difference, to_ref);
            }
        },
        0x1a => {
            try popExpected(stack, height, .externref, frame);
            try push(stack, height, abstractRef(.any, true));
        },
        0x1b => {
            try popExpected(stack, height, abstractRef(.any, true), frame);
            try push(stack, height, .externref);
        },
        0x1c => {
            try popExpected(stack, height, .i32, frame);
            try push(stack, height, abstractRef(.i31, false));
        },
        0x1d, 0x1e => {
            try popExpected(stack, height, abstractRef(.i31, true), frame);
            try push(stack, height, .i32);
        },
        0x20, 0x21 => {
            const type_index = try cursor.readU32();
            const descriptor_index = try descriptorForType(types, type_index);
            try popExpected(stack, height, exactRef(descriptor_index, true), frame);
            const fields = try structureFields(types, type_index);
            if (op == 0x21) {
                for (fields) |field| if (!isDefaultableStorage(field.storage)) return error.TypeMismatch;
            } else {
                var i = fields.len;
                while (i > 0) {
                    i -= 1;
                    try popExpected(stack, height, storageValueType(fields[i].storage), frame);
                }
            }
            try push(stack, height, exactRef(type_index, false));
        },
        0x22 => {
            const type_index = try cursor.readU32();
            const descriptor_index = try descriptorForType(types, type_index);
            const object_ref = try popAnyReference(stack, height, frame);
            var exact = false;
            if (object_ref) |actual| {
                if (!valueTypeAssignable(actual, concreteRef(type_index, true), types)) return error.TypeMismatch;
                exact = valueTypeAssignable(actual, exactRef(type_index, true), types);
            } else {
                exact = true;
            }
            try push(stack, height, if (exact) exactRef(descriptor_index, false) else concreteRef(descriptor_index, false));
        },
        0x23, 0x24 => {
            const heap = try readHeapType(cursor);
            try validateHeapTypeIndex(heap, types);
            _ = try popDescriptorOperand(stack, height, frame, types, heap);
            const target_type = try descriptorTargetType(heap, types);
            try popExpected(stack, height, abstractRef(.any, true), frame);
            const nullable = op == 0x24;
            try push(stack, height, if (heap == .exact_index) exactRef(target_type, nullable) else concreteRef(target_type, nullable));
        },
        0x25, 0x26 => {
            const flags = try cursor.byte();
            if (flags > 3) return error.InvalidSectionPayload;
            const depth = try cursor.readU32();
            const from_heap = try readHeapType(cursor);
            const to_heap = try readHeapType(cursor);
            try validateHeapTypeIndex(from_heap, types);
            try validateHeapTypeIndex(to_heap, types);
            _ = try popDescriptorOperand(stack, height, frame, types, to_heap);
            const from_ref = ValueType{ .gc_ref = .{ .nullable = flags & 1 != 0, .heap = from_heap } };
            const to_ref = ValueType{ .gc_ref = .{ .nullable = flags & 2 != 0, .heap = to_heap } };
            if (!valueTypesShareHeapTop(from_ref, to_ref, types)) return error.TypeMismatch;
            const target = try controlTarget(frames, frame_count, depth);
            try popExpected(stack, height, from_ref, frame);
            const difference = referenceDifference(from_ref, to_ref);
            if (op == 0x25) {
                try branchOnReference(stack, height, target, frame, to_ref, difference);
            } else {
                try branchOnReference(stack, height, target, frame, difference, to_ref);
            }
        },
        0x1f => {
            return error.UnsupportedFeature; // Shared GC references are not implemented.
        },
        else => return error.UnsupportedInstruction,
    }
}

fn structureFields(types: []const TypeDef, index: u32) Error![]const FieldType {
    if (index >= types.len) return error.InvalidTypeIndex;
    return switch (types[index].composite) {
        .structure => |fields| fields,
        else => error.InvalidTypeIndex,
    };
}

fn arrayField(types: []const TypeDef, index: u32) Error!FieldType {
    if (index >= types.len) return error.InvalidTypeIndex;
    return switch (types[index].composite) {
        .array => |field| field,
        else => error.InvalidTypeIndex,
    };
}

fn storageValueType(storage: StorageType) ValueType {
    return switch (storage) {
        .i8, .i16 => .i32,
        .value => |value_type| value_type,
    };
}

fn isDefaultableStorage(storage: StorageType) bool {
    return switch (storage) {
        .i8, .i16 => true,
        .value => |value_type| switch (value_type) {
            .gc_ref => |reference| reference.nullable,
            .funcref, .externref, .exnref => true,
            else => true,
        },
    };
}

fn concreteRef(index: u32, nullable: bool) ValueType {
    return .{ .gc_ref = .{ .nullable = nullable, .heap = .{ .type_index = index } } };
}

fn exactRef(index: u32, nullable: bool) ValueType {
    return .{ .gc_ref = .{ .nullable = nullable, .heap = .{ .exact_index = index } } };
}

fn abstractRef(heap: AbstractHeapType, nullable: bool) ValueType {
    return .{ .gc_ref = .{ .nullable = nullable, .heap = .{ .abstract = heap } } };
}

fn storageTypeAssignable(actual: StorageType, expected: StorageType, types: []const TypeDef) bool {
    if (std.meta.activeTag(actual) != std.meta.activeTag(expected)) return false;
    return switch (actual) {
        .i8, .i16 => true,
        .value => |value_type| valueTypeAssignable(value_type, expected.value, types),
    };
}

fn descriptorForType(types: []const TypeDef, type_index: u32) Error!u32 {
    if (type_index >= types.len) return error.InvalidTypeIndex;
    if (types[type_index].composite != .structure) return error.InvalidDescriptor;
    return types[type_index].descriptor_index orelse error.InvalidDescriptor;
}

fn descriptorTargetType(heap: HeapType, types: []const TypeDef) Error!u32 {
    const type_index = switch (heap) {
        .type_index, .exact_index => |index| index,
        .abstract => return error.InvalidDescriptor,
    };
    _ = try descriptorForType(types, type_index);
    return type_index;
}

/// Pops the descriptor associated with a cast target. Exact targets require
/// an exact descriptor reference; non-exact targets accept concrete refs.
fn popDescriptorOperand(
    stack: *[MaxStackValues]ValueType,
    height: *usize,
    frame: *ControlFrame,
    types: []const TypeDef,
    target_heap: HeapType,
) Error!bool {
    const target_type = try descriptorTargetType(target_heap, types);
    const descriptor_index = try descriptorForType(types, target_type);
    const actual = try popAnyReference(stack, height, frame);
    const exact_target = target_heap == .exact_index;
    if (actual) |actual_type| {
        if (!valueTypeAssignable(actual_type, concreteRef(descriptor_index, true), types)) return error.TypeMismatch;
        if (exact_target and !valueTypeAssignable(actual_type, exactRef(descriptor_index, true), types)) return error.TypeMismatch;
    }
    return exact_target;
}

fn valueTypesShareHeapTop(a: ValueType, b: ValueType, types: []const TypeDef) bool {
    const a_ref = referenceType(a) orelse return false;
    const b_ref = referenceType(b) orelse return false;
    const a_top = heapTop(a_ref.heap, types) orelse return false;
    const b_top = heapTop(b_ref.heap, types) orelse return false;
    return heapTypeEql(a_top, b_top);
}

fn heapTop(heap: HeapType, types: []const TypeDef) ?HeapType {
    return switch (heap) {
        .type_index, .exact_index => |index| blk: {
            if (index >= types.len) return null;
            const top: AbstractHeapType = switch (std.meta.activeTag(types[index].composite)) {
                .function => .func,
                .structure, .array => .any,
            };
            break :blk .{ .abstract = top };
        },
        .abstract => |abstract| .{ .abstract = switch (abstract) {
            .func, .nofunc => .func,
            .external, .noextern => .external,
            .any, .eq, .i31, .structure, .array, .none => .any,
            .exn, .noexn => .exn,
        } },
    };
}

fn popAnyReference(stack: *[MaxStackValues]ValueType, height: *usize, frame: *ControlFrame) Error!?ValueType {
    if (height.* == frame.height and frame.unreachable_state) return null;
    const value_type = try popAny(stack, height, frame);
    if (value_type == .bot) return null;
    if (!isReferenceType(value_type)) return error.TypeMismatch;
    return value_type;
}

fn topReferenceType(heap: HeapType, types: []const TypeDef) Error!ValueType {
    const top = heapTop(heap, types) orelse return error.InvalidTypeIndex;
    return valueTypeFromHeap(top, true);
}

fn nonNullReference(value_type: ?ValueType) ValueType {
    const value = value_type orelse return .bot;
    if (value == .bot) return .bot;
    const reference = referenceType(value).?;
    return .{ .gc_ref = .{ .nullable = false, .heap = reference.heap } };
}

fn ensureTailResults(callee: FuncType, caller: FuncType, types: []const TypeDef) Error!void {
    if (callee.results.len != caller.results.len) return error.TypeMismatch;
    for (callee.results, caller.results) |actual, expected| {
        if (!valueTypeAssignable(actual, expected, types)) return error.TypeMismatch;
    }
}
