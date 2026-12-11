// .NET Framework 4 / C# 5. No disk-writing API is imported or invoked.
// Native contracts: learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createfilew
// and learn.microsoft.com/windows/win32/api/winioctl/ns-winioctl-storage_device_descriptor
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace SgHomeUsb
{
    public static class VerifiedUsb
    {
        internal const string ExpectedSerial = ""; // Configure locally; never commit a real device serial.
        internal const long ExpectedCapacity = 123010547712L;
        internal const long RootOffset = 134217728L;
        internal const long RootLength = 3085959168L;
        internal const int SectorBytes = 512;
        private const ulong ImageLastLba = 6291455UL;
        private const ulong PhysicalLastLba = (ulong)(ExpectedCapacity / SectorBytes - 1L);
        private static readonly Guid ExpectedDiskGuid = Guid.Empty; // Configure the independently verified disk GUID locally.
        private static readonly Guid LinuxRootType = new Guid("4f68bce3-e8cd-4db1-96e7-fbcaf984b709");
        private static readonly Guid BiosType = new Guid("21686148-6449-6e6f-744e-656564454649");
        private static readonly Guid EfiType = new Guid("c12a7328-f81f-11d2-ba4b-00a0c93ec93b");

        public static VerifiedUsbContext Open()
        {
            // The public template must fail before it enumerates or opens any disk.
            if (String.IsNullOrWhiteSpace(ExpectedSerial) || ExpectedDiskGuid == Guid.Empty)
                throw new InvalidOperationException("Device identity is not configured. Set the verified serial and disk GUID in a private local copy before building.");
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                throw new PlatformNotSupportedException("The verified USB reader requires Windows.");
            VerifiedUsbContext selected = null;
            bool accessDenied = false;
            try
            {
                // Enumerate the current DOS device names; never assume PhysicalDrive2.
                foreach (int number in NativeUsb.PhysicalDriveNumbers())
                {
                    SafeFileHandle handle = NativeUsb.CreateFileW(
                        @"\\.\PhysicalDrive" + number.ToString(CultureInfo.InvariantCulture),
                        0x80000000U, 3U, IntPtr.Zero, 3U, 0x20000000U, IntPtr.Zero);
                    if (handle.IsInvalid)
                    {
                        int error = Marshal.GetLastWin32Error();
                        accessDenied |= error == 5;
                        handle.Dispose();
                        continue;
                    }
                    try
                    {
                        UsbDescriptor descriptor;
                        try { descriptor = NativeUsb.Descriptor(handle); }
                        catch (IOException) { continue; } // An unrelated device can lack this property.
                        if (!String.Equals(descriptor.Serial, ExpectedSerial, StringComparison.OrdinalIgnoreCase))
                            continue;
                        if (selected != null)
                            throw new IOException("More than one attached physical disk reports the expected USB serial; refusing ambiguity.");
                        NativeUsb.VerifyIdentity(handle, number, descriptor);
                        RawUsbDevice raw = new RawUsbDevice(handle, number);
                        handle = null; // Ownership moves once, retaining this exact verified handle.
                        try
                        {
                            bool usedBackupTable = VerifyLayout(raw);
                            selected = new VerifiedUsbContext(raw, number, usedBackupTable);
                        }
                        catch { raw.Dispose(); throw; }
                    }
                    finally { if (handle != null) handle.Dispose(); }
                }
                if (selected == null)
                    throw new IOException("The expected SanDisk USB (serial " + ExpectedSerial + ") was not found or could not be verified."
                        + (accessDenied ? " Windows denied raw-disk access; run the application with administrator permission." : ""));
                return selected;
            }
            catch { if (selected != null) selected.Dispose(); throw; }
        }

        private static bool VerifyLayout(RawUsbDevice raw)
        {
            byte[] mbr = raw.ReadBytes(0, SectorBytes);
            Require(mbr[510] == 0x55 && mbr[511] == 0xAA, "The protective MBR signature is missing.");
            int protectiveEntries = 0;
            for (int i = 0; i < 4; i++)
            {
                int entry = 446 + i * 16;
                if (mbr[entry + 4] == 0) continue;
                Require(mbr[entry + 4] == 0xEE && NativeUsb.U32(mbr, entry + 8) == 1,
                    "The USB has an unexpected hybrid or non-protective MBR.");
                protectiveEntries++;
            }
            Require(protectiveEntries == 1, "The USB must contain one protective MBR entry.");

            GptHeader primary = ReadHeader(raw, 1UL);
            // Windows can relocate the GPT metadata after reinsertion without changing
            // any partition. Accept the source-image end or this exact device's end.
            ulong backupLba = primary.OtherLba;
            Require(backupLba == ImageLastLba || backupLba == PhysicalLastLba,
                "The backup GPT is at neither the source-image boundary nor the verified physical disk boundary.");
            Require(primary.LastUsable < backupLba, "The GPT usable sectors overlap its backup header.");
            GptHeader backup = ReadHeader(raw, backupLba);
            Require(backup.OtherLba == 1UL, "The backup GPT does not point to the primary header.");
            Require(primary.FirstUsable == backup.FirstUsable && primary.LastUsable == backup.LastUsable
                && primary.EntryCount == backup.EntryCount && primary.EntrySize == backup.EntrySize
                && primary.TableCrc == backup.TableCrc, "The primary and backup GPT metadata disagree.");
            int tableLength = checked((int)(primary.EntryCount * primary.EntrySize));
            ulong tableSectors = ((ulong)tableLength + SectorBytes - 1) / SectorBytes;
            Require(primary.TableLba >= 2UL && primary.TableLba + tableSectors <= primary.FirstUsable,
                "The primary GPT table overlaps usable sectors.");
            Require(backup.TableLba > backup.LastUsable && backup.TableLba + tableSectors == backupLba,
                "The backup GPT table overlaps usable sectors or does not end before its header.");
            byte[] primaryTable = raw.ReadBytes(checked((long)primary.TableLba * SectorBytes), tableLength);
            byte[] backupTable = raw.ReadBytes(checked((long)backup.TableLba * SectorBytes), tableLength);
            Require(Crc32(backupTable, 0, backupTable.Length) == backup.TableCrc, "The backup GPT partition table CRC32 is invalid.");
            bool primaryTableValid = Crc32(primaryTable, 0, primaryTable.Length) == primary.TableCrc;
            if (primaryTableValid)
                for (int i = 0; i < primaryTable.Length; i++)
                    Require(primaryTable[i] == backupTable[i], "The two valid GPT partition tables differ.");
            // Both headers have independently passed CRC and consensus checks above.
            // A valid backup table can supply the read-only view when the primary
            // table checksum fails. This never repairs or changes either copy.
            byte[] table = primaryTableValid ? primaryTable : backupTable;

            int rootCount = 0, biosCount = 0, efiCount = 0, used = 0;
            HashSet<Guid> partitionIds = new HashSet<Guid>();
            List<ulong[]> ranges = new List<ulong[]>();
            for (uint index = 0; index < primary.EntryCount; index++)
            {
                int offset = checked((int)(index * primary.EntrySize));
                Guid type = NativeUsb.GuidAt(table, offset);
                if (type == Guid.Empty) continue;
                used++;
                Guid id = NativeUsb.GuidAt(table, offset + 16);
                Require(id != Guid.Empty && partitionIds.Add(id), "GPT partition identifiers are empty or repeated.");
                ulong first = NativeUsb.U64(table, offset + 32), last = NativeUsb.U64(table, offset + 40);
                Require(first >= primary.FirstUsable && first <= last && last <= primary.LastUsable,
                    "A GPT partition is outside the validated usable sectors.");
                ulong count = last - first + 1UL;
                foreach (ulong[] range in ranges)
                    Require(last < range[0] || first > range[1], "GPT partitions overlap.");
                ranges.Add(new ulong[] { first, last });
                if (type == LinuxRootType)
                {
                    rootCount++;
                    Require(first == 262144UL && count == 6027264UL,
                        "The Linux root partition does not match the verified image layout.");
                }
                else if (type == BiosType)
                {
                    biosCount++;
                    Require(first == 2048UL && count == 6144UL,
                        "The BIOS partition does not match the verified image layout.");
                }
                else if (type == EfiType)
                {
                    efiCount++;
                    Require(first == 8192UL && count == 253952UL,
                        "The EFI partition does not match the verified image layout.");
                }
                else throw new IOException("The USB contains an unexpected GPT partition type.");
            }
            Require(used == 3 && rootCount == 1 && biosCount == 1 && efiCount == 1,
                "The USB must contain exactly the three expected partitions and one Linux root partition.");
            byte[] magic = raw.ReadBytes(RootOffset + 1024L + 56L, 2);
            Require(magic[0] == 0x53 && magic[1] == 0xEF, "The selected root partition has no ext4 superblock signature.");
            return !primaryTableValid;
        }

        private static GptHeader ReadHeader(RawUsbDevice raw, ulong lba)
        {
            byte[] bytes = raw.ReadBytes(checked((long)lba * SectorBytes), SectorBytes);
            Require(Encoding.ASCII.GetString(bytes, 0, 8) == "EFI PART", "The GPT header signature is missing.");
            Require(NativeUsb.U32(bytes, 8) == 0x00010000U && NativeUsb.U32(bytes, 20) == 0,
                "The GPT header revision or reserved field is unsupported.");
            uint headerSize = NativeUsb.U32(bytes, 12), expectedCrc = NativeUsb.U32(bytes, 16);
            Require(headerSize >= 92 && headerSize <= SectorBytes, "The GPT header size is invalid.");
            for (int i = 16; i < 20; i++) bytes[i] = 0;
            Require(Crc32(bytes, 0, (int)headerSize) == expectedCrc, "The GPT header CRC32 is invalid.");
            Require(NativeUsb.U64(bytes, 24) == lba && NativeUsb.GuidAt(bytes, 56) == ExpectedDiskGuid,
                "The GPT location or disk identifier does not match the verified source image.");
            GptHeader h = new GptHeader();
            h.OtherLba = NativeUsb.U64(bytes, 32);
            h.FirstUsable = NativeUsb.U64(bytes, 40);
            h.LastUsable = NativeUsb.U64(bytes, 48);
            h.TableLba = NativeUsb.U64(bytes, 72);
            h.EntryCount = NativeUsb.U32(bytes, 80);
            h.EntrySize = NativeUsb.U32(bytes, 84);
            h.TableCrc = NativeUsb.U32(bytes, 88);
            Require(h.FirstUsable >= 34UL && h.FirstUsable <= 2048UL && h.FirstUsable <= h.LastUsable
                && h.LastUsable < PhysicalLastLba && h.OtherLba <= PhysicalLastLba,
                "The GPT usable bounds are invalid for the verified physical disk.");
            Require(h.EntrySize == 128U && h.EntryCount >= 15U && h.EntryCount <= 4096U,
                "The GPT partition entry array has unsupported dimensions.");
            Require(h.TableLba >= 2UL && h.TableLba < PhysicalLastLba, "The GPT partition table address is invalid.");
            return h;
        }

        internal static void Require(bool condition, string message)
        { if (!condition) throw new IOException(message); }

        private static uint Crc32(byte[] bytes, int offset, int count)
        {
            uint crc = 0xFFFFFFFFU;
            for (int i = offset; i < offset + count; i++)
            {
                crc ^= bytes[i];
                for (int bit = 0; bit < 8; bit++)
                    crc = (crc >> 1) ^ ((crc & 1U) != 0 ? 0xEDB88320U : 0U);
            }
            return crc ^ 0xFFFFFFFFU;
        }

        private sealed class GptHeader
        {
            internal ulong OtherLba, FirstUsable, LastUsable, TableLba;
            internal uint EntryCount, EntrySize, TableCrc;
        }
    }

    public sealed class VerifiedUsbContext : IDisposable
    {
        private readonly RawUsbDevice device;
        public Stream RootStream { get; private set; }
        public string IdentitySummary { get; private set; }
        public string Serial { get; private set; }
        public int DiskNumber { get; private set; }

        internal VerifiedUsbContext(RawUsbDevice raw, int number, bool usedBackupTable)
        {
            device = raw;
            DiskNumber = number;
            Serial = VerifiedUsb.ExpectedSerial;
            RootStream = new UsbPartitionStream(raw, VerifiedUsb.RootOffset, VerifiedUsb.RootLength);
            IdentitySummary = "SanDisk Ultra USB 3.0 | Serial " + Serial + " | PhysicalDrive"
                + number.ToString(CultureInfo.InvariantCulture) + " | Verified Linux root | Read only"
                + (usedBackupTable ? " | Backup GPT table in use; primary table checksum failed" : "");
        }

        // Uses only IOCTLs on the retained handle; never reopens a disk or moves RootStream.Position.
        public void CheckPresent() { device.CheckPresent(); }
        public void Dispose() { RootStream.Dispose(); }
    }

    internal sealed class UsbPartitionStream : Stream
    {
        private readonly RawUsbDevice device;
        private readonly long start, length;
        private readonly byte[] cache = new byte[65536];
        private long position, cacheStart = -1;
        private int cacheCount;
        private volatile bool disposed;

        internal UsbPartitionStream(RawUsbDevice raw, long offset, long count)
        {
            VerifiedUsb.Require(offset >= 0 && count >= 0 && offset <= VerifiedUsb.ExpectedCapacity - count
                && offset % VerifiedUsb.SectorBytes == 0 && count % VerifiedUsb.SectorBytes == 0,
                "The root stream bounds are invalid.");
            device = raw; start = offset; length = count;
        }
        public override bool CanRead { get { return !disposed; } }
        public override bool CanSeek { get { return !disposed; } }
        public override bool CanWrite { get { return false; } }
        public override long Length { get { lock (device.Sync) { EnsureOpen(); return length; } } }
        public override long Position
        {
            get { lock (device.Sync) { EnsureOpen(); return position; } }
            set { Seek(value, SeekOrigin.Begin); }
        }
        private void EnsureOpen()
        {
            if (disposed) throw new ObjectDisposedException("UsbPartitionStream");
            device.EnsureOpen();
        }
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (buffer == null) throw new ArgumentNullException("buffer");
            if (offset < 0 || count < 0 || offset > buffer.Length || count > buffer.Length - offset)
                throw new ArgumentOutOfRangeException("offset", "The requested buffer range is invalid.");
            lock (device.Sync)
            {
                EnsureOpen();
                int wanted = (int)Math.Min((long)count, length - position), completed = 0;
                while (completed < wanted)
                {
                    if (cacheStart < 0 || position < cacheStart || position >= cacheStart + cacheCount)
                    {
                        cacheStart = -1; cacheCount = 0; // Failed reads can never expose stale data.
                        long block = (position / cache.Length) * cache.Length;
                        int take = (int)Math.Min((long)cache.Length, length - block);
                        device.ReadAligned(checked(start + block), cache, 0, take);
                        cacheStart = block; cacheCount = take;
                    }
                    int inCache = (int)(position - cacheStart);
                    int n = Math.Min(wanted - completed, cacheCount - inCache);
                    Buffer.BlockCopy(cache, inCache, buffer, offset + completed, n);
                    position += n; completed += n;
                }
                return completed;
            }
        }
        public override int ReadByte()
        {
            byte[] one = new byte[1];
            return Read(one, 0, 1) == 0 ? -1 : one[0];
        }
        public override long Seek(long offset, SeekOrigin origin)
        {
            lock (device.Sync)
            {
                EnsureOpen();
                long basis;
                switch (origin)
                {
                    case SeekOrigin.Begin: basis = 0; break;
                    case SeekOrigin.Current: basis = position; break;
                    case SeekOrigin.End: basis = length; break;
                    default: throw new ArgumentOutOfRangeException("origin");
                }
                long next;
                try { next = checked(basis + offset); }
                catch (OverflowException e) { throw new IOException("The requested seek overflows the partition address range.", e); }
                if (next < 0 || next > length) throw new IOException("Cannot seek outside the verified root partition.");
                position = next;
                return position;
            }
        }
        public override void Flush() { lock (device.Sync) { EnsureOpen(); } }
        public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException("The USB stream is read only."); }
        public override void WriteByte(byte value) { throw new NotSupportedException("The USB stream is read only."); }
        public override void SetLength(long value) { throw new NotSupportedException("The USB stream is read only."); }
        protected override void Dispose(bool disposing)
        {
            if (disposing)
                lock (device.Sync)
                {
                    if (!disposed) { disposed = true; cacheStart = -1; cacheCount = 0; device.Dispose(); }
                }
            base.Dispose(disposing);
        }
    }

    internal sealed class RawUsbDevice : IDisposable
    {
        internal readonly object Sync = new object();
        private readonly SafeFileHandle handle;
        private readonly SafeAlignedBuffer nativeBuffer;
        private readonly int number;
        private bool disposed;
        private IOException fault;
        internal RawUsbDevice(SafeFileHandle source, int diskNumber)
        {
            handle = source; number = diskNumber;
            try { nativeBuffer = new SafeAlignedBuffer(); }
            catch { source.Dispose(); throw; }
        }
        internal void EnsureOpen()
        {
            if (disposed) throw new ObjectDisposedException("VerifiedUsbContext");
            if (fault != null) throw new IOException("The verified USB is no longer available. Close and reopen it after reconnecting.", fault);
        }
        internal void CheckPresent()
        {
            lock (Sync)
            {
                EnsureOpen();
                try { NativeUsb.VerifyIdentity(handle, number, NativeUsb.Descriptor(handle)); }
                catch (IOException e) { fault = e; throw; }
            }
        }
        internal byte[] ReadBytes(long physicalOffset, int count)
        {
            VerifiedUsb.Require(physicalOffset >= 0 && count >= 0 && physicalOffset <= VerifiedUsb.ExpectedCapacity - count,
                "A metadata read exceeds the verified physical disk.");
            int prefix = (int)(physicalOffset % VerifiedUsb.SectorBytes);
            int alignedCount = checked(((prefix + count + VerifiedUsb.SectorBytes - 1) / VerifiedUsb.SectorBytes) * VerifiedUsb.SectorBytes);
            byte[] temporary = new byte[alignedCount];
            ReadAligned(physicalOffset - prefix, temporary, 0, alignedCount);
            byte[] result = new byte[count];
            Buffer.BlockCopy(temporary, prefix, result, 0, count);
            return result;
        }
        internal void ReadAligned(long physicalOffset, byte[] output, int offset, int count)
        {
            lock (Sync)
            {
                EnsureOpen();
                VerifiedUsb.Require(physicalOffset >= 0 && count >= 0 && physicalOffset <= VerifiedUsb.ExpectedCapacity - count
                    && physicalOffset % VerifiedUsb.SectorBytes == 0 && count % VerifiedUsb.SectorBytes == 0,
                    "A raw read is unaligned or outside the verified disk.");
                if (output == null || offset < 0 || offset > output.Length || count > output.Length - offset)
                    throw new ArgumentOutOfRangeException("offset");
                try
                {
                    int completed = 0;
                    while (completed < count)
                    {
                        int take = Math.Min(65536, count - completed);
                        long target = checked(physicalOffset + completed), moved;
                        if (!NativeUsb.SetFilePointerEx(handle, target, out moved, 0U))
                            throw NativeUsb.Error("Seeking the verified USB", Marshal.GetLastWin32Error());
                        VerifiedUsb.Require(moved == target, "The USB driver returned an unexpected read position.");
                        uint actual;
                        if (!NativeUsb.ReadFile(handle, nativeBuffer.Aligned, (uint)take, out actual, IntPtr.Zero))
                            throw NativeUsb.Error("Reading the verified USB (it may have been unplugged)", Marshal.GetLastWin32Error());
                        VerifiedUsb.Require(actual == (uint)take, "The verified USB returned a short read; reconnect it before reopening.");
                        Marshal.Copy(nativeBuffer.Aligned, output, offset + completed, take);
                        GC.KeepAlive(nativeBuffer);
                        completed += take;
                    }
                }
                catch (IOException e) { fault = e; throw; }
            }
        }
        public void Dispose()
        {
            lock (Sync)
            {
                if (disposed) return;
                disposed = true;
                handle.Dispose(); nativeBuffer.Dispose();
            }
        }
    }

    internal sealed class SafeAlignedBuffer : SafeHandleZeroOrMinusOneIsInvalid
    {
        internal readonly IntPtr Aligned;
        internal SafeAlignedBuffer() : base(true)
        {
            SetHandle(Marshal.AllocHGlobal(65536 + 65535));
            Aligned = new IntPtr((handle.ToInt64() + 65535L) & ~65535L);
        }
        protected override bool ReleaseHandle() { Marshal.FreeHGlobal(handle); return true; }
    }

    internal sealed class UsbDescriptor
    {
        internal string Serial, Vendor, Product;
        internal uint Bus;
    }

    internal static class NativeUsb
    {
        private const uint GetDeviceNumber = 0x002D1080U, QueryProperty = 0x002D1400U;
        private const uint GetLength = 0x0007405CU, GetGeometry = 0x000700A0U;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        internal static extern SafeFileHandle CreateFileW(string fileName, uint desiredAccess, uint shareMode,
            IntPtr securityAttributes, uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        private static extern uint QueryDosDeviceW(string deviceName, [Out] char[] targetPath, uint maxCharacters);
        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeviceIoControl(SafeFileHandle device, uint controlCode,
            [In] byte[] input, uint inputSize, [Out] byte[] output, uint outputSize,
            out uint returned, IntPtr overlapped);
        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetFilePointerEx(SafeFileHandle file, long distance, out long newPosition, uint method);
        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ReadFile(SafeFileHandle file, IntPtr buffer, uint count, out uint read, IntPtr overlapped);

        internal static IOException Error(string action, int code)
        { return new IOException(action + ": " + new Win32Exception(code).Message + " (Windows " + code.ToString(CultureInfo.InvariantCulture) + ").", new Win32Exception(code)); }

        internal static List<int> PhysicalDriveNumbers()
        {
            for (int size = 65536; size <= 1048576; size *= 2)
            {
                char[] names = new char[size];
                uint length = QueryDosDeviceW(null, names, (uint)names.Length);
                if (length == 0)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 122) continue;
                    throw Error("Enumerating physical disks", error);
                }
                HashSet<int> unique = new HashSet<int>();
                foreach (string name in new string(names, 0, checked((int)length)).Split('\0'))
                {
                    const string prefix = "PhysicalDrive";
                    int number;
                    if (name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                        && Int32.TryParse(name.Substring(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out number)
                        && number >= 0 && number <= 65535) unique.Add(number);
                }
                List<int> result = new List<int>(unique); result.Sort(); return result;
            }
            throw new IOException("The Windows device-name inventory exceeds the bounded reader limit.");
        }

        internal static UsbDescriptor Descriptor(SafeFileHandle handle)
        {
            byte[] query = new byte[12]; // StorageDeviceProperty=0, PropertyStandardQuery=0.
            byte[] header = new byte[8]; uint returned;
            bool ok = DeviceIoControl(handle, QueryProperty, query, 12U, header, 8U, out returned, IntPtr.Zero);
            if (!ok)
            {
                int code = Marshal.GetLastWin32Error();
                if ((code != 122 && code != 234) || returned < 8U) throw Error("Querying the USB identity descriptor", code);
            }
            VerifiedUsb.Require(returned >= 8U, "The USB descriptor header is truncated.");
            uint size = U32(header, 4);
            VerifiedUsb.Require(size >= 36U && size <= 1048576U, "The USB identity descriptor size is invalid.");
            byte[] bytes = Control(handle, QueryProperty, query, checked((int)size), 36, "Reading the USB identity descriptor");
            uint declared = U32(bytes, 4);
            VerifiedUsb.Require(declared >= 36U && declared <= (uint)bytes.Length, "The USB descriptor is incomplete.");
            return new UsbDescriptor { Serial = AsciiField(bytes, U32(bytes, 24), declared),
                Vendor = AsciiField(bytes, U32(bytes, 12), declared), Product = AsciiField(bytes, U32(bytes, 16), declared), Bus = U32(bytes, 28) };
        }

        internal static void VerifyIdentity(SafeFileHandle handle, int expectedNumber, UsbDescriptor descriptor)
        {
            VerifiedUsb.Require(String.Equals(descriptor.Serial, VerifiedUsb.ExpectedSerial, StringComparison.OrdinalIgnoreCase),
                "The open handle no longer reports the expected USB serial.");
            VerifiedUsb.Require(descriptor.Bus == 7U, "The open physical disk is not on the USB bus.");
            string model = Alphanumeric(descriptor.Vendor + descriptor.Product);
            VerifiedUsb.Require(model.Contains("SANDISK") && model.Contains("ULTRAUSB30"), "The USB model does not match SanDisk Ultra USB 3.0.");
            byte[] number = Control(handle, GetDeviceNumber, null, 12, 12, "Verifying the physical disk number");
            uint partition = U32(number, 8);
            VerifiedUsb.Require(U32(number, 0) == 7U && U32(number, 4) == (uint)expectedNumber
                && (partition == 0U || partition == UInt32.MaxValue), "The open handle is not the expected whole physical disk.");
            byte[] length = Control(handle, GetLength, null, 8, 8, "Verifying the USB capacity");
            VerifiedUsb.Require(U64(length, 0) == (ulong)VerifiedUsb.ExpectedCapacity, "The physical USB capacity has changed.");
            byte[] geometry = Control(handle, GetGeometry, null, 256, 32, "Verifying the USB sector size");
            VerifiedUsb.Require(U32(geometry, 20) == VerifiedUsb.SectorBytes && U64(geometry, 24) == (ulong)VerifiedUsb.ExpectedCapacity,
                "The physical disk geometry does not match the source's 512-byte sectors and verified capacity.");
        }

        private static byte[] Control(SafeFileHandle handle, uint code, byte[] input, int outputSize, int minimum, string action)
        {
            byte[] output = new byte[outputSize]; uint returned;
            if (!DeviceIoControl(handle, code, input, input == null ? 0U : (uint)input.Length,
                output, (uint)output.Length, out returned, IntPtr.Zero))
                throw Error(action, Marshal.GetLastWin32Error());
            VerifiedUsb.Require(returned >= (uint)minimum && returned <= (uint)output.Length, action + " returned an incomplete descriptor.");
            if (returned != (uint)output.Length) Array.Resize(ref output, (int)returned);
            return output;
        }
        private static string AsciiField(byte[] bytes, uint offset, uint declared)
        {
            if (offset == 0U) return String.Empty;
            VerifiedUsb.Require(offset >= 36U && offset < declared, "A USB identity string has an invalid offset.");
            int end = (int)offset;
            while (end < (int)declared && bytes[end] != 0) end++;
            VerifiedUsb.Require(end < (int)declared, "A USB identity string is not terminated.");
            return Encoding.ASCII.GetString(bytes, (int)offset, end - (int)offset).Trim();
        }
        private static string Alphanumeric(string value)
        {
            StringBuilder text = new StringBuilder();
            foreach (char c in value) if (Char.IsLetterOrDigit(c)) text.Append(Char.ToUpperInvariant(c));
            return text.ToString();
        }
        internal static uint U32(byte[] bytes, int offset) { return BitConverter.ToUInt32(bytes, offset); }
        internal static ulong U64(byte[] bytes, int offset) { return BitConverter.ToUInt64(bytes, offset); }
        internal static Guid GuidAt(byte[] bytes, int offset)
        { byte[] value = new byte[16]; Buffer.BlockCopy(bytes, offset, value, 0, 16); return new Guid(value); }
    }
}
