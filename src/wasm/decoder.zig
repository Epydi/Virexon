//! Built-in WebAssembly core binary framing and section parser.
const std = @import("std");

pub const Error = error{
    InvalidMagic,
    UnsupportedVersion,
    UnexpectedEnd,
    InvalidLeb128,
    SectionTooLarge,
    UnknownSection,
    DuplicateSection,
    InvalidSectionOrder,
    InvalidCustomSection,
    InvalidSectionPayload,
    FunctionCodeCountMismatch,
};

/// A section payload points into the original module; keep that buffer alive.
pub const Section = struct {
    id: u8,
    offset: usize,
    payload_offset: usize,
    payload: []const u8,
};

/// Header and framing summary associated with a decoded section vector.
/// `bytes` must remain alive while sections or the info are in use.
pub const ModuleInfo = struct {
    bytes: []const u8,
    binary_version: u32,
    byte_length: usize,
    section_count: usize,
    standard_section_mask: u16,
    custom_section_count: usize,
    function_count: u32,
    code_count: u32,
};

/// Owned section-vector allocation. The payload slices still borrow `bytes`.
pub const Module = struct {
    sections: []Section,
    info: ModuleInfo,
    allocator: std.mem.Allocator,

    pub fn deinit(self: *Module) void {
        self.allocator.free(self.sections);
    }
};

pub const ParseDiagnostic = struct {
    code: Error,
    /// Offset of the section/header region being decoded when parsing failed.
    offset: usize,
};

pub const ParseOutcome = union(enum) {
    module: Module,
    invalid: ParseDiagnostic,
};

pub const Decoder = struct {
    bytes: []const u8,
    offset: usize,

    /// Core WebAssembly 1.x-3.0 modules use binary format version 1.
    pub fn init(bytes: []const u8) Error!Decoder {
        if (bytes.len < 8) return error.UnexpectedEnd;
        if (!std.mem.eql(u8, bytes[0..4], "\x00asm")) return error.InvalidMagic;
        if (std.mem.readInt(u32, bytes[4..8], .little) != 1) return error.UnsupportedVersion;
        return .{ .bytes = bytes, .offset = 8 };
    }

    pub fn next(self: *Decoder) Error!?Section {
        if (self.offset == self.bytes.len) return null;
        const start = self.offset;
        const id = self.bytes[self.offset];
        self.offset += 1;
        const size = try self.readU32();
        const payload_offset = self.offset;
        if (size > self.bytes.len - self.offset) return error.SectionTooLarge;
        self.offset += size;
        return .{ .id = id, .offset = start, .payload_offset = payload_offset, .payload = self.bytes[payload_offset..self.offset] };
    }

    /// Reads a WebAssembly varuint32, including valid non-minimal encodings.
    pub fn readU32(self: *Decoder) Error!u32 {
        var result: u32 = 0;
        for (0..5) |i| {
            if (self.offset == self.bytes.len) return error.UnexpectedEnd;
            const byte = self.bytes[self.offset];
            self.offset += 1;
            if (i == 4 and byte & 0xf0 != 0) return error.InvalidLeb128;
            result |= @as(u32, byte & 0x7f) << @as(u5, @intCast(i * 7));
            if (byte & 0x80 == 0) return result;
        }
        return error.InvalidLeb128;
    }
};

/// Iterates module sections and checks IDs, canonical order, uniqueness, and
/// framing rules that do not require the semantic validator.
pub const Parser = struct {
    decoder: Decoder,
    last_order: u8 = 0,
    seen: [32]u8 = @splat(0),
    function_count: u32 = 0,
    code_count: u32 = 0,
    completed: bool = false,

    pub fn init(bytes: []const u8) Error!Parser {
        return .{ .decoder = try Decoder.init(bytes) };
    }

    pub fn next(self: *Parser) Error!?Section {
        if (self.completed) return null;
        const section = (try self.decoder.next()) orelse {
            if (self.function_count != self.code_count) return error.FunctionCodeCountMismatch;
            self.completed = true;
            return null;
        };
        const order = sectionOrder(section.id) orelse return error.UnknownSection;
        if (section.id != 0) {
            const byte_index = section.id / 8;
            const bit = @as(u8, 1) << @as(u3, @intCast(section.id % 8));
            if (self.seen[byte_index] & bit != 0) return error.DuplicateSection;
            if (order <= self.last_order) return error.InvalidSectionOrder;
            self.seen[byte_index] |= bit;
            self.last_order = order;
        }
        switch (section.id) {
            0 => try validateCustom(section.payload),
            3 => self.function_count = try validateU32Vector(section.payload),
            8, 12 => try validateSingleU32(section.payload),
            10 => self.code_count = try validateCodeBodies(section.payload),
            else => {}, // The separate validator parses standard section contents.
        }
        return section;
    }
};

/// Reads a complete module into a section vector while preserving payloads as
/// zero-copy slices of the caller's input buffer.
pub fn parseModule(allocator: std.mem.Allocator, bytes: []const u8) !Module {
    return switch (try parseModuleDetailed(allocator, bytes)) {
        .module => |module| module,
        .invalid => |diagnostic| diagnostic.code,
    };
}

/// Non-throwing WebAssembly parse result (allocation failures still propagate).
/// Malformed input includes the parser error code and approximate source offset.
pub fn parseModuleDetailed(allocator: std.mem.Allocator, bytes: []const u8) !ParseOutcome {
    var parser = Parser.init(bytes) catch |err| return .{ .invalid = .{ .code = err, .offset = 0 } };
    var sections = std.ArrayList(Section).empty;
    defer sections.deinit(allocator);
    while (true) {
        const start_offset = parser.decoder.offset;
        const next_section = parser.next() catch |err| {
            return .{ .invalid = .{ .code = err, .offset = start_offset } };
        };
        const section = next_section orelse break;
        try sections.append(allocator, section);
    }
    const owned_sections = try sections.toOwnedSlice(allocator);
    var standard_section_mask: u16 = 0;
    var custom_section_count: usize = 0;
    for (owned_sections) |section| {
        if (section.id == 0) {
            custom_section_count += 1;
        } else {
            standard_section_mask |= @as(u16, 1) << @as(u4, @intCast(section.id));
        }
    }
    return .{ .module = .{
        .sections = owned_sections,
        .allocator = allocator,
        .info = .{
            .bytes = bytes,
            .binary_version = 1,
            .byte_length = bytes.len,
            .section_count = owned_sections.len,
            .standard_section_mask = standard_section_mask,
            .custom_section_count = custom_section_count,
            .function_count = parser.function_count,
            .code_count = parser.code_count,
        },
    } };
}

/// Ensures a caller-supplied vector and summary are exactly the framing parsed
/// from their source module. This also rechecks standard section order/counts.
pub fn validateSectionVector(sections: []const Section, info: ModuleInfo) Error!void {
    if (info.binary_version != 1 or info.byte_length != info.bytes.len or info.section_count != sections.len) return error.InvalidSectionPayload;
    var parser = try Parser.init(info.bytes);
    var standard_section_mask: u16 = 0;
    var custom_section_count: usize = 0;
    for (sections) |section| {
        const parsed = (try parser.next()) orelse return error.InvalidSectionPayload;
        if (parsed.id != section.id or parsed.offset != section.offset or
            parsed.payload_offset != section.payload_offset or parsed.payload.len != section.payload.len or
            parsed.payload.ptr != section.payload.ptr)
        {
            return error.InvalidSectionPayload;
        }
        if (section.id == 0) {
            custom_section_count += 1;
        } else {
            standard_section_mask |= @as(u16, 1) << @as(u4, @intCast(section.id));
        }
    }
    if ((try parser.next()) != null) return error.InvalidSectionPayload;
    if (parser.function_count != info.function_count or parser.code_count != info.code_count or
        standard_section_mask != info.standard_section_mask or custom_section_count != info.custom_section_count)
    {
        return error.InvalidSectionPayload;
    }
}

fn sectionOrder(id: u8) ?u8 {
    return switch (id) {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4 => 4,
        5 => 5,
        13 => 6, // tag section is between memory and global
        6 => 7,
        7 => 8,
        8 => 9,
        9 => 10,
        12 => 11, // data-count precedes code despite its larger ID
        10 => 12,
        11 => 13,
        else => null,
    };
}

/// Human-readable name for a Core WebAssembly section ID.
pub fn sectionName(id: u8) []const u8 {
    return switch (id) {
        0 => "custom",
        1 => "type",
        2 => "import",
        3 => "function",
        4 => "table",
        5 => "memory",
        6 => "global",
        7 => "export",
        8 => "start",
        9 => "element",
        10 => "code",
        11 => "data",
        12 => "data_count",
        13 => "tag",
        else => "unknown",
    };
}

fn validateCustom(payload: []const u8) Error!void {
    var reader = Decoder{ .bytes = payload, .offset = 0 };
    const name_len = try reader.readU32();
    if (name_len > payload.len - reader.offset) return error.InvalidCustomSection;
    const name = payload[reader.offset .. reader.offset + name_len];
    if (!std.unicode.utf8ValidateSlice(name)) return error.InvalidCustomSection;
}

fn validateU32Vector(payload: []const u8) Error!u32 {
    var reader = Decoder{ .bytes = payload, .offset = 0 };
    const count = try reader.readU32();
    var i: u32 = 0;
    while (i < count) : (i += 1) _ = try reader.readU32();
    if (reader.offset != payload.len) return error.InvalidSectionPayload;
    return count;
}

fn validateSingleU32(payload: []const u8) Error!void {
    var reader = Decoder{ .bytes = payload, .offset = 0 };
    _ = try reader.readU32();
    if (reader.offset != payload.len) return error.InvalidSectionPayload;
}

fn validateCodeBodies(payload: []const u8) Error!u32 {
    var reader = Decoder{ .bytes = payload, .offset = 0 };
    const count = try reader.readU32();
    var i: u32 = 0;
    while (i < count) : (i += 1) {
        const body_size = try reader.readU32();
        if (body_size == 0 or body_size > payload.len - reader.offset) return error.InvalidSectionPayload;
        reader.offset += body_size;
    }
    if (reader.offset != payload.len) return error.InvalidSectionPayload;
    return count;
}
