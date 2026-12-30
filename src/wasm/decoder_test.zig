const std = @import("std");
const wasm = @import("decoder.zig");

test "empty module and section framing" {
    var empty = try wasm.Decoder.init("\x00asm\x01\x00\x00\x00");
    try std.testing.expectEqual(@as(?wasm.Section, null), try empty.next());
    const bytes = "\x00asm\x01\x00\x00\x00\x01\x03abc\x00\x00";
    var decoder = try wasm.Decoder.init(bytes);
    const first = (try decoder.next()).?;
    try std.testing.expectEqual(@as(u8, 1), first.id);
    try std.testing.expectEqual(@as(usize, 8), first.offset);
    try std.testing.expectEqual(@as(usize, 10), first.payload_offset);
    try std.testing.expectEqualStrings("abc", first.payload);
    try std.testing.expectEqual(@as(u8, 0), (try decoder.next()).?.id);
    try std.testing.expectEqual(@as(?wasm.Section, null), try decoder.next());
}

test "invalid header and section framing" {
    try std.testing.expectError(error.UnexpectedEnd, wasm.Decoder.init("\x00asm"));
    try std.testing.expectError(error.InvalidMagic, wasm.Decoder.init("xxxx\x01\x00\x00\x00"));
    try std.testing.expectError(error.UnsupportedVersion, wasm.Decoder.init("\x00asm\x02\x00\x00\x00"));
    var short = try wasm.Decoder.init("\x00asm\x01\x00\x00\x00\x01\x03a");
    try std.testing.expectError(error.SectionTooLarge, short.next());
    var incomplete = try wasm.Decoder.init("\x00asm\x01\x00\x00\x00\x01\x80");
    try std.testing.expectError(error.UnexpectedEnd, incomplete.next());
    var overflow = try wasm.Decoder.init("\x00asm\x01\x00\x00\x00\x01\xff\xff\xff\xff\x10");
    try std.testing.expectError(error.InvalidLeb128, overflow.next());
}

test "section parser ordering and function/code sizes" {
    const valid = "\x00asm\x01\x00\x00\x00" ++
        "\x03\x02\x01\x00" ++ // one function, type zero
        "\x0a\x04\x01\x02\x00\x0b"; // one body
    var parser = try wasm.Parser.init(valid);
    try std.testing.expectEqual(@as(u8, 3), (try parser.next()).?.id);
    try std.testing.expectEqual(@as(u8, 10), (try parser.next()).?.id);
    try std.testing.expectEqual(@as(?wasm.Section, null), try parser.next());

    const reversed = "\x00asm\x01\x00\x00\x00\x0a\x01\x00\x01\x01\x00";
    var bad_order = try wasm.Parser.init(reversed);
    _ = try bad_order.next();
    try std.testing.expectError(error.InvalidSectionOrder, bad_order.next());

    var missing_code = try wasm.Parser.init("\x00asm\x01\x00\x00\x00\x03\x02\x01\x00");
    _ = try missing_code.next();
    try std.testing.expectError(error.FunctionCodeCountMismatch, missing_code.next());
}

test "custom section may occur anywhere" {
    const bytes = "\x00asm\x01\x00\x00\x00\x01\x01\x00\x00\x02\x01x\x02\x01\x00";
    var parser = try wasm.Parser.init(bytes);
    try std.testing.expectEqual(@as(u8, 1), (try parser.next()).?.id);
    try std.testing.expectEqual(@as(u8, 0), (try parser.next()).?.id);
    try std.testing.expectEqual(@as(u8, 2), (try parser.next()).?.id);
    try std.testing.expectEqual(@as(?wasm.Section, null), try parser.next());
}

test "parseModule returns zero-copy section vector and module info" {
    const bytes = "\x00asm\x01\x00\x00\x00" ++ "\x01\x01\x00\x00\x01\x00";
    var module = try wasm.parseModule(std.testing.allocator, bytes);
    defer module.deinit();
    try std.testing.expectEqual(@as(usize, 2), module.sections.len);
    try std.testing.expectEqual(@as(u32, 1), module.info.binary_version);
    try std.testing.expectEqual(bytes.len, module.info.byte_length);
    try std.testing.expectEqual(@as(usize, 1), module.info.custom_section_count);
    try std.testing.expectEqual(@as(u16, 1 << 1), module.info.standard_section_mask);
    try wasm.validateSectionVector(module.sections, module.info);
}

test "parseModuleDetailed reports an invalid section offset" {
    const bytes = "\x00asm\x01\x00\x00\x00" ++ "\x0a\x01\x00\x01\x01\x00";
    var outcome = try wasm.parseModuleDetailed(std.testing.allocator, bytes);
    switch (outcome) {
        .module => |*module| {
            module.deinit();
            return error.TestUnexpectedResult;
        },
        .invalid => |diagnostic| {
            try std.testing.expectEqual(error.InvalidSectionOrder, diagnostic.code);
            try std.testing.expectEqual(@as(usize, 11), diagnostic.offset);
        },
    }
}

test "varuint32 accepts padded encodings and maximum value" {
    var padded = try wasm.Decoder.init("\x00asm\x01\x00\x00\x00\x00\x80\x00");
    try std.testing.expectEqual(@as(usize, 0), (try padded.next()).?.payload.len);
    var max = wasm.Decoder{ .bytes = "\xff\xff\xff\xff\x0f", .offset = 0 };
    try std.testing.expectEqual(std.math.maxInt(u32), try max.readU32());
}
