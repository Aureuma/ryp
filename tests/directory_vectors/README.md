# Directory vectors

Each `.hex` file is one stream of directory records, the plaintext inside an encrypted folder.
`INTERNALS.md` specifies the records.

- A line that starts with `#` is a comment about the bytes below it.
- All other lines are bytes in hex, two digits each. Spaces and line breaks mean nothing.
- Name lengths (2 bytes) and file sizes (8 bytes) are little-endian.

A file with the prefix `bad-` breaks one rule, and a reader must reject it. All other files are valid
trees. The files were not made by ryp. They are written by hand from the specification. The tests in
`src/tree/decode.rs` list the expected result of each one.
