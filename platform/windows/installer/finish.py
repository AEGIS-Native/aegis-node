#!/usr/bin/env python3
"""finish.py PACKAGE UNIX_TIME PRODUCT_CODE: what wixl 0.103 leaves open in a package of Windows Installer.

1. The old version goes INSIDE the change (after InstallInitialize), so that a change that fails can bring it back; wixl puts it before.
2. The time and the number of the package come from the source, so that one source gives one file.
MSIBUILD names the program msibuild of msitools."""
import os, struct, subprocess, sys, uuid
package, at, product = sys.argv[1], int(sys.argv[2]), sys.argv[3]
subprocess.run([os.environ.get('MSIBUILD', 'msibuild'), package, '-q',
    "UPDATE `InstallExecuteSequence` SET `Sequence`=1501 WHERE `Action`='RemoveExistingProducts'"], check=True)
data = bytearray(open(package, 'rb').read())
# The property set of the summary (MS-OLEPS): 9 is the package's own number, 12 and 13 are when it was made and last written.
mark = bytes.fromhex('e0859ff2f94f6810ab9108002b27b3d9')
if data.count(mark) != 1: sys.exit('no single summary in the package')
start = data.index(mark) - 28 + struct.unpack_from('<I', data, data.index(mark) + 16)[0]
size, count = struct.unpack_from('<II', data, start)
if not 0 < count < 32 or size > 4096: sys.exit('the summary is not where it should be')
where = dict(struct.unpack_from('<II', data, start + 8 + 8 * i) for i in range(count))
own = ('{%s}' % uuid.uuid5(uuid.UUID(product), 'package')).upper().encode() + b'\0'
kind, length = struct.unpack_from('<II', data, start + where[9])
if kind != 30 or length != len(own): sys.exit('the package has no number of the usual form')
data[start + where[9] + 8:start + where[9] + 8 + length] = own
for key in (12, 13):
    if struct.unpack_from('<I', data, start + where[key])[0] != 64: sys.exit('no time in the summary')
    struct.pack_into('<Q', data, start + where[key] + 4, (at + 11644473600) * 10000000)
open(package, 'wb').write(data)
