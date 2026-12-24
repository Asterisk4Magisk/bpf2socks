// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "core/json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char *bpf2socks_json_read_file(const char *path) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) return NULL;
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return NULL;
    }
    long length = ftell(file);
    if (length < 0 || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return NULL;
    }
    char *data = calloc((size_t)length + 1U, 1U);
    if (data == NULL) {
        fclose(file);
        return NULL;
    }
    if (fread(data, 1U, (size_t)length, file) != (size_t)length ||
        memchr(data, '\0', (size_t)length) != NULL) {
        free(data);
        fclose(file);
        return NULL;
    }
    fclose(file);
    return data;
}

static size_t whitespace(const char *pos) {
    return strspn(pos, " \t\r\n");
}

/* Walk direct members only. Skip strings and whole nested values before
 * looking for the next key, even when a string contains braces or quotes. */
static char *skip_string(char *pos) {
    while (*++pos != '"') {
        if ((unsigned char)*pos < 0x20U) return NULL;
        if (*pos == '\\' && *++pos == '\0') return NULL;
    }
    return pos + 1;
}

static char *skip_value(char *pos) {
    if (*pos == '"') return skip_string(pos);
    if (*pos != '[' && *pos != '{') {
        size_t length = strcspn(pos, " \t\r\n,]}");
        return length == 0U ? NULL : pos + length;
    }
    /* Bound nesting even in ignored fields. */
    char closing[32] = {*pos == '[' ? ']' : '}'};
    size_t depth = 1U;
    ++pos;
    while (depth != 0U) {
        pos = strpbrk(pos, "\"[]{}");
        if (pos == NULL) return NULL;
        if (*pos == '"') {
            pos = skip_string(pos);
            if (pos == NULL) return NULL;
        } else if (*pos == '[' || *pos == '{') {
            if (depth == sizeof(closing)) return NULL;
            closing[depth++] = *pos == '[' ? ']' : '}';
            ++pos;
        } else {
            --depth;
            if (*pos != closing[depth]) return NULL;
            ++pos;
        }
    }
    return pos;
}

struct bpf2socks_json_field {
    const char *name;
    char *value;
};

static char *json_value_pos(const struct bpf2socks_json_object *json, const char *key) {
    for (size_t i = 0; i < json->count; ++i) {
        if (strcmp(json->fields[i].name, key) == 0) return json->fields[i].value;
    }
    return NULL;
}

/* Index each object once. The key and value strings borrow the file buffer.
 * In particular a large UID list is skipped once per enclosing object. */
static bool parse_object(char *text, struct bpf2socks_json_object *out) {
    char *pos = text + whitespace(text);
    if (*pos != '{') return false;
    ++pos;
    pos += whitespace(pos);
    if (*pos == '}') return pos[1U + whitespace(pos + 1)] == '\0';

    size_t capacity = 0U;
    for (;;) {
        if (*pos != '"') return false;
        char *name = pos + 1;
        pos = strpbrk(name, "\"\\");
        if (pos == NULL || *pos != '"') return false;
        *pos = '\0';
        if (json_value_pos(out, name) != NULL) return false;
        ++pos;
        pos += whitespace(pos);
        if (*pos != ':') return false;
        char *value = pos + 1U + whitespace(pos + 1);
        char *end = skip_value(value);
        if (end == NULL) return false;
        pos = end + whitespace(end);
        char delimiter = *pos;
        *end = '\0';

        if (out->count == capacity) {
            capacity = capacity == 0U ? 8U : capacity * 2U;
            if (capacity > SIZE_MAX / sizeof(*out->fields)) return false;
            void *fields = realloc(out->fields, capacity * sizeof(*out->fields));
            if (fields == NULL) return false;
            out->fields = fields;
        }
        out->fields[out->count++] = (struct bpf2socks_json_field){name, value};
        if (delimiter != ',' && delimiter != '}') return false;
        ++pos;
        pos += whitespace(pos);
        if (delimiter == '}') return *pos == '\0';
    }
}

bool bpf2socks_json_parse(char *text, struct bpf2socks_json_object *root,
    const char *key, struct bpf2socks_json_object *child) {
    if (!parse_object(text, root)) return false;
    char *value = json_value_pos(root, key);
    return value == NULL || parse_object(value, child);
}

bool bpf2socks_json_has_key(const struct bpf2socks_json_object *json, const char *key) {
    return json_value_pos(json, key) != NULL;
}

/* Parses an unsigned decimal at pos; no sign, at most max_value. */
static bool parse_json_uint(const char *pos, uint32_t max_value, uint32_t *value, const char **end_out) {
    if (*pos < '0' || *pos > '9') return false;
    uint64_t parsed = 0U;
    while (*pos >= '0' && *pos <= '9') {
        parsed = parsed * 10U + (uint64_t)(*pos - '0');
        if (parsed > max_value) return false;
        ++pos;
    }
    *value = (uint32_t)parsed;
    *end_out = pos;
    return true;
}

bool bpf2socks_json_uint_field(
    const struct bpf2socks_json_object *json,
    const char *key,
    uint32_t max_value,
    uint32_t *value) {
    const char *pos = json_value_pos(json, key);
    if (pos == NULL) return true;
    if (!parse_json_uint(pos, max_value, value, &pos)) return false;
    return *pos == '\0';
}

bool bpf2socks_json_bool_field(
    const struct bpf2socks_json_object *json,
    const char *key,
    bool *value) {
    const char *pos = json_value_pos(json, key);
    if (pos == NULL) return true;
    if (strcmp(pos, "true") == 0) *value = true;
    else if (strcmp(pos, "false") == 0) *value = false;
    else return false;
    return true;
}

bool bpf2socks_json_string(
    const struct bpf2socks_json_object *json,
    const char *key,
    char *out,
    size_t out_size) {
    if (out_size == 0U) return false;
    const char *pos = json_value_pos(json, key);
    if (pos == NULL || *pos != '"') return false;
    ++pos;
    const char *end = strchr(pos, '"');
    if (end == NULL || end[1] != '\0') return false;
    size_t length = (size_t)(end - pos);
    /* A truncated path or address would silently name a different resource. */
    if (length >= out_size) {
        out[0] = '\0';
        return false;
    }
    memcpy(out, pos, length);
    out[length] = '\0';
    return true;
}

bool bpf2socks_json_uint_array(
    const struct bpf2socks_json_object *json,
    const char *key,
    uint32_t *out,
    size_t *count,
    size_t max_count) {
    *count = 0U;
    const char *pos = json_value_pos(json, key);
    if (pos == NULL) return true;
    if (*pos != '[') return false;
    ++pos;
    pos += whitespace(pos);
    if (*pos == ']') return true;
    for (;;) {
        if (*count >= max_count) return false;
        if (!parse_json_uint(pos, UINT32_MAX, &out[*count], &pos)) return false;
        ++(*count);
        pos += whitespace(pos);
        if (*pos == ']') return true;
        if (*pos != ',') return false;
        ++pos;
        pos += whitespace(pos);
    }
}

bool bpf2socks_json_string_array(
    const struct bpf2socks_json_object *json,
    const char *key,
    char *out,
    size_t row_size,
    size_t *count,
    size_t max_count) {
    if (count == NULL) return false;
    *count = 0U;
    if (json == NULL || key == NULL || out == NULL || row_size == 0U) return false;

    const char *pos = json_value_pos(json, key);
    if (pos == NULL) return true;
    if (*pos != '[') return false;
    ++pos;
    pos += whitespace(pos);
    if (*pos == ']') return true;

    for (;;) {
        if (*pos == '\0' || *count >= max_count || *pos != '"') return false;
        ++pos;
        const char *end = strchr(pos, '"');
        if (end == NULL) return false;
        size_t length = (size_t)(end - pos);
        if (length >= row_size) return false;
        char *slot = out + (*count * row_size);
        memcpy(slot, pos, length);
        slot[length] = '\0';
        ++(*count);
        pos = end + 1U + whitespace(end + 1);
        if (*pos == ']') return true;
        if (*pos != ',') return false;
        ++pos;
        pos += whitespace(pos);
        if (*pos == ']') return false;
    }
}

void bpf2socks_json_print_string(const char *value) {
    putchar('"');
    if (value != NULL) {
        for (const char *ptr = value; *ptr != '\0'; ++ptr) {
            if (*ptr == '"' || *ptr == '\\') {
                putchar('\\');
                putchar(*ptr);
            } else if ((unsigned char)*ptr < 0x20U) {
                printf("\\u%04x", (unsigned int)(unsigned char)*ptr);
            } else {
                putchar(*ptr);
            }
        }
    }
    putchar('"');
}
