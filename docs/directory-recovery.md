# Recovering an encrypted folder

ryp 0.11.0 and later restore encrypted folders. rypt 0.8.0 and older versions of ryp decrypt the same file
without an error, but write one file of records and no folder. This page is for people who have such an old
version, or only the file that it wrote.

## You still have the encrypted file

This is the easy case, and nothing is lost. Get a current version and decrypt the original `.ryp` file again:

1. Install ryp with `brew install aureuma/ryp/ryp`, or download it from the
   [releases](https://github.com/Aureuma/ryp/releases) and check it against `checksums.txt`.
2. Make sure that `ryp --version` prints 0.11.0 or later.
3. Restore the folder with the same password or key as before:

   ```console
   $ ryp --verify Photos.ryp
   $ ryp -d -o Photos-restored Photos.ryp
   ```

`-o` avoids a conflict with the file `Photos` that the old version may have written. When the folder is
complete, you can delete that file.

## You only have the output of an old version

The file has all names and contents, not encrypted. It starts with the letters `RYPD`.

**It is not a ZIP, TAR or 7-Zip archive.** Renaming it does not help, and archive programs cannot open it or may
damage it with a repair function. ryp has no command to unpack it either, because ryp does not guess from the
content of a file. Work on a copy.

After the five bytes `52 59 50 44 01`, the file is a sequence of records. The first byte of each says what it is:

| First byte | What follows | What to do |
|---|---|---|
| `01` | name | create a folder with this name in the current folder, and go into it |
| `02` | name, size, data | create a file with this name in the current folder, and copy the data to it |
| `03` | nothing | go back to the parent folder |
| `00` | nothing | stop. This is the last byte of the file |

- A name is two bytes for its length, then that many bytes of UTF-8 text.
- A size is eight bytes. The data has exactly that many bytes, and the next record follows directly.
- Lengths and sizes have the lowest byte first: `05 00` is 5, and `00 01` is 256.

### Example

This is a complete file, as `xxd -g 1` shows it:

```text
00000000: 52 59 50 44 01 02 05 00 2e 6e 6f 74 65 03 00 00  RYPD.....note...
00000010: 00 00 00 00 00 61 62 63 01 05 00 45 6d 70 74 79  .....abc...Empty
00000020: 03 01 06 00 50 65 6f 70 6c 65 02 01 00 41 00 00  ....People...A..
00000030: 00 00 00 00 00 00 03 00                          ........
```

| Offset | Bytes | Meaning |
|--:|---|---|
| 0 | `52 59 50 44 01` | `RYPD`, version 1 |
| 5 | `02` | a file |
| 6 | `05 00` `2e 6e 6f 74 65` | its name has 5 bytes: `.note` |
| 13 | `03 00 00 00 00 00 00 00` | its size is 3 |
| 21 | `61 62 63` | its data: `abc` |
| 24 | `01` | a folder |
| 25 | `05 00` `45 6d 70 74 79` | its name has 5 bytes: `Empty` |
| 32 | `03` | back to the parent. `Empty` has no entries |
| 33 | `01` | a folder |
| 34 | `06 00` `50 65 6f 70 6c 65` | its name has 6 bytes: `People` |
| 42 | `02` | a file in `People` |
| 43 | `01 00` `41` | its name has 1 byte: `A` |
| 46 | `00 00 00 00 00 00 00 00` | its size is 0, so there is no data |
| 54 | `03` | back to the parent |
| 55 | `00` | the end |

The result:

```text
.note          abc
Empty/
People/
  A            (empty)
```

To copy the data of one file out by hand, use its offset and size. For `.note`:

```sh
tail -c +22 records | head -c 3 > .note
```

`tail` counts from 1, so the number is the offset plus 1.

For more than a few files, write a small program that follows the table. It must refuse names that contain `/`
or `\` and the names `.` and `..`, so it cannot write outside its folder.
[INTERNALS.md](../INTERNALS.md#directories) has the complete rules.

## Leftover `.ryp-` files and folders

ryp writes to a hidden file or folder whose name starts with `.ryp-`, beside the result, and renames it when it
is complete. After an error, ryp deletes it. After a crash, a power failure or a forced stop, it can stay behind.

- It is incomplete. Do not use it as a backup or as a restored folder.
- When no ryp is running, you can delete it. The original folder and the encrypted file are not in it.
- After an interrupted decryption it contains decrypted data. Deleting it does not erase that data securely, and
  a cloud service that syncs the folder may have copied it already.
- Disks such as exFAT have no safe rename. There, a crash at the very end can also leave an incomplete file
  under the final name. `ryp --verify` tells whether an encrypted file is complete.
- ryp never deletes leftovers of an earlier run by itself. `ls -a` shows them.

Then run the same ryp command again.
