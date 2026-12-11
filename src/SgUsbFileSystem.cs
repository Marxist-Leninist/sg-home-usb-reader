// SPDX-License-Identifier: MIT
// Original SG Home USB filesystem adapter. C# 5 / .NET Framework 4.0.
// The caller owns the ExtFileSystem and its verified, read-only partition stream.
// This class never opens a Windows path or a physical device.
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using DiscUtils;
using DiscUtils.Ext;
using Fsp;
using FsInfo = Fsp.Interop.FileInfo;
using VolumeInfo = Fsp.Interop.VolumeInfo;

namespace SgHomeUsb
{
    public sealed class SgUsbFileSystem : FileSystemBase, IDisposable
    {
        private const int Ok = 0;
        private const int ReadOnly = unchecked((int)0xC00000A2);
        private const int NotFound = unchecked((int)0xC0000034);
        private const int PathNotFound = unchecked((int)0xC000003A);
        private const int InvalidParameter = unchecked((int)0xC000000D);
        private const int InvalidHandle = unchecked((int)0xC0000008);
        private const int AccessDenied = unchecked((int)0xC0000022);
        private const int NotSupported = unchecked((int)0xC00000BB);
        private const int IoError = unchecked((int)0xC0000185);
        private const int EndOfFile = unchecked((int)0xC0000011);
        private const int NotDirectory = unchecked((int)0xC0000103);
        private const int IsDirectory = unchecked((int)0xC00000BA);
        private const uint WriteAccess = 0x00000002U | 0x00000004U | 0x00000010U |
            0x00000040U | 0x00000100U | 0x00010000U | 0x00040000U |
            0x00080000U | 0x40000000U | 0x10000000U;
        private const uint DirectoryOption = 0x00000001U;
        private const uint NonDirectoryOption = 0x00000040U;
        private const uint DeleteOnCloseOption = 0x00001000U;
        private const uint ReadOnlyAttribute = 0x00000001U;
        private const uint DirectoryAttribute = 0x00000010U;

        private readonly object gate = new object();
        private readonly ExtFileSystem filesystem;
        private readonly byte[] security;
        private readonly byte[] readBuffer = new byte[65536];
        private readonly HashSet<OpenHandle> handles = new HashSet<OpenHandle>();
        private bool disposed;

        private sealed class Description
        {
            internal string Path;
            internal bool Directory;
            internal bool ReadableFile;
            internal FsInfo Info;
        }

        private sealed class Entry
        {
            internal string Name;
            internal FsInfo Info;
        }

        private sealed class OpenHandle
        {
            internal Description Description;
            internal Stream Data;
            internal List<Entry> Entries;
            internal bool Closed;
        }

        public SgUsbFileSystem(ExtFileSystem filesystem, string ownerSid)
        {
            if (filesystem == null) throw new ArgumentNullException("filesystem");
            if (filesystem.CanWrite) throw new ArgumentException("The ext4 filesystem must be read-only.");
            SecurityIdentifier owner = new SecurityIdentifier(ownerSid);
            if (!owner.IsAccountSid()) throw new ArgumentException("An individual account SID is required.");
            this.filesystem = filesystem;
            // Protected DACL: only the selected account, SYSTEM and Administrators.
            // No Everyone, Authenticated Users or inherited ACEs. Writes remain denied
            // by the adapter and by the read-only source, regardless of token privilege.
            string sid = owner.Value;
            RawSecurityDescriptor sd = new RawSecurityDescriptor(
                "O:" + sid + "G:" + sid + "D:P" +
                "(A;;FRFX;;;" + sid + ")(A;;FRFX;;;SY)(A;;FRFX;;;BA)");
            security = new byte[sd.BinaryLength];
            sd.GetBinaryForm(security, 0);
        }

        public byte[] SecurityDescriptor
        {
            get { return (byte[])security.Clone(); }
        }

        public override int Init(object hostObject)
        {
            FileSystemHost host = (FileSystemHost)hostObject;
            host.SectorSize = 4096;
            host.SectorsPerAllocationUnit = 1;
            host.MaxComponentLength = 255;
            host.FileInfoTimeout = 1000;
            host.CaseSensitiveSearch = true;
            host.CasePreservedNames = true;
            host.UnicodeOnDisk = true;
            host.PersistentAcls = true;
            host.ReparsePoints = false; // Linux symlinks are resolved by DiscUtils inside this filesystem.
            host.NamedStreams = false;
            host.ExtendedAttributes = false;
            host.PassQueryDirectoryPattern = false; // WinFsp filters the complete enumeration.
            host.FileSystemName = "SGExt4";
            // WinFsp 2.2 FileSystemHost has no ReadOnlyVolume property.
            // Read-only is enforced by the source, the parser and every mutation callback below.
            return Ok;
        }

        private void CheckLive()
        {
            if (disposed) throw new ObjectDisposedException("SgUsbFileSystem");
        }

        private static string Normalize(string path)
        {
            if (path == null) throw new ArgumentNullException("path");
            if (path.IndexOf('\0') >= 0 || path.IndexOf(':') >= 0)
                throw new ArgumentException("Invalid filesystem path.");
            List<string> parts = new List<string>();
            foreach (string part in path.Replace('/', '\\').Split('\\'))
            {
                if (part.Length == 0 || part == ".") continue;
                if (part == "..")
                {
                    if (parts.Count == 0) throw new ArgumentException("Path leaves the Linux root.");
                    parts.RemoveAt(parts.Count - 1);
                }
                else parts.Add(part);
            }
            return "\\" + String.Join("\\", parts.ToArray());
        }

        private static string Parent(string path)
        {
            int split = path.LastIndexOf('\\');
            return split <= 0 ? "\\" : path.Substring(0, split);
        }

        private static string Leaf(string path)
        {
            return path.Substring(path.LastIndexOf('\\') + 1);
        }

        private static ulong FileTime(DateTime value)
        {
            try { return (ulong)Math.Max(0L, value.ToFileTimeUtc()); }
            catch (ArgumentOutOfRangeException) { return 0; }
        }

        // Caller holds gate. DiscUtils resolves symlink paths through its own VFS;
        // no target is ever passed to System.IO.File, Directory, or Path.GetFullPath.
        private Description Describe(string requestedPath)
        {
            CheckLive();
            string path = Normalize(requestedPath);
            UnixFileSystemInfo unix = filesystem.GetUnixFileInfo(path);
            bool directory = path == "\\" || unix.FileType == UnixFileType.Directory;
            bool readable = unix.FileType == UnixFileType.Regular;
            long length = 0;
            if (unix.FileType == UnixFileType.Link)
            {
                try
                {
                    // GetDirectory inside DiscUtils resolves a final directory symlink.
                    filesystem.GetFileSystemEntries(path);
                    directory = true;
                }
                catch (DirectoryNotFoundException)
                {
                    // A file symlink is opened through the parser to obtain target length.
                    try
                    {
                        using (Stream target = filesystem.OpenFile(path, FileMode.Open, FileAccess.Read))
                            length = target.Length;
                        readable = true;
                    }
                    catch (FileNotFoundException) { readable = true; } // Listed, but Open reports missing target.
                    catch (DirectoryNotFoundException) { readable = true; }
                }
                catch (FileNotFoundException) { readable = true; } // Broken/cyclic link, not a host path.
            }
            else if (readable)
                length = filesystem.GetFileLength(path);
            if (length < 0) throw new IOException("Invalid ext4 file length.");
            FsInfo info = new FsInfo();
            info.FileAttributes = ReadOnlyAttribute | (directory ? DirectoryAttribute : 0U);
            info.ReparseTag = 0;
            info.FileSize = directory ? 0UL : (ulong)length;
            info.AllocationSize = (info.FileSize + 4095UL) & ~4095UL;
            info.CreationTime = FileTime(filesystem.GetCreationTimeUtc(path));
            info.LastAccessTime = FileTime(filesystem.GetLastAccessTimeUtc(path));
            info.LastWriteTime = FileTime(filesystem.GetLastWriteTimeUtc(path));
            info.ChangeTime = info.LastWriteTime;
            info.IndexNumber = unix.Inode < 0 ? 0UL : (ulong)unix.Inode;
            info.HardLinks = 0;
            return new Description { Path = path, Directory = directory, ReadableFile = readable, Info = info };
        }

        private OpenHandle Handle(object node, object descriptor)
        {
            CheckLive();
            OpenHandle handle = descriptor as OpenHandle ?? node as OpenHandle;
            if (handle == null || handle.Closed || !handles.Contains(handle))
                throw new ObjectDisposedException("Filesystem handle");
            return handle;
        }

        private static int MapError(Exception ex)
        {
            if (ex is FileNotFoundException) return NotFound;
            if (ex is DirectoryNotFoundException) return PathNotFound;
            if (ex is UnauthorizedAccessException) return AccessDenied;
            if (ex is ObjectDisposedException) return InvalidHandle;
            if (ex is ArgumentException || ex is OverflowException) return InvalidParameter;
            if (ex is NotSupportedException || ex is NotImplementedException) return NotSupported;
            return IoError;
        }

        public override int ExceptionHandler(Exception ex) { return MapError(ex); }

        public override int GetVolumeInfo(out VolumeInfo info)
        {
            info = new VolumeInfo();
            lock (gate)
            {
                try
                {
                    CheckLive();
                    info.TotalSize = (ulong)Math.Max(0L, filesystem.Size);
                    info.FreeSize = (ulong)Math.Max(0L, filesystem.AvailableSpace);
                    info.SetVolumeLabel("SGHomeUSB");
                    return Ok;
                }
                catch (Exception ex) { return MapError(ex); }
            }
        }

        public override int GetSecurityByName(string fileName, out uint attributes, ref byte[] descriptor)
        {
            attributes = 0;
            lock (gate)
            {
                try
                {
                    attributes = Describe(fileName).Info.FileAttributes;
                    descriptor = SecurityDescriptor;
                    return Ok;
                }
                catch (Exception ex) { return MapError(ex); }
            }
        }

        public override int Open(string fileName, uint createOptions, uint grantedAccess,
            out object fileNode, out object fileDesc, out FsInfo info, out string normalizedName)
        {
            fileNode = fileDesc = null;
            info = new FsInfo();
            normalizedName = null;
            if ((grantedAccess & WriteAccess) != 0 || (createOptions & DeleteOnCloseOption) != 0)
                return ReadOnly;
            lock (gate)
            {
                Stream data = null;
                try
                {
                    Description item = Describe(fileName);
                    if ((createOptions & DirectoryOption) != 0 && !item.Directory) return NotDirectory;
                    if ((createOptions & NonDirectoryOption) != 0 && item.Directory) return IsDirectory;
                    if (!item.Directory && item.ReadableFile)
                    {
                        data = filesystem.OpenFile(item.Path, FileMode.Open, FileAccess.Read);
                        if (data.CanWrite) throw new IOException("Unexpected writable ext4 stream.");
                        if (data.Length != (long)item.Info.FileSize)
                            throw new IOException("Ext4 file size changed during open.");
                    }
                    OpenHandle handle = new OpenHandle { Description = item, Data = data };
                    handles.Add(handle);
                    data = null;
                    fileNode = fileDesc = handle;
                    info = item.Info;
                    normalizedName = item.Path;
                    return Ok;
                }
                catch (Exception ex) { return MapError(ex); }
                finally { if (data != null) data.Dispose(); }
            }
        }

        public override void Cleanup(object fileNode, object fileDesc, string fileName, uint flags)
        {
            // No delete-on-close or metadata update is possible on this filesystem.
        }

        public override void Close(object fileNode, object fileDesc)
        {
            lock (gate)
            {
                OpenHandle handle = fileDesc as OpenHandle ?? fileNode as OpenHandle;
                if (handle == null || handle.Closed) return;
                handle.Closed = true;
                handles.Remove(handle);
                if (handle.Data != null) handle.Data.Dispose();
                handle.Data = null;
                handle.Entries = null;
            }
        }

        public override int Read(object fileNode, object fileDesc, IntPtr buffer,
            ulong offset, uint length, out uint transferred)
        {
            transferred = 0;
            lock (gate)
            {
                try
                {
                    OpenHandle handle = Handle(fileNode, fileDesc);
                    if (handle.Description.Directory) return IsDirectory;
                    if (length == 0) return Ok;
                    if (buffer == IntPtr.Zero || length > Int32.MaxValue || offset > Int64.MaxValue)
                        return InvalidParameter;
                    if (offset >= handle.Description.Info.FileSize || handle.Data == null) return EndOfFile;
                    int wanted = (int)Math.Min((ulong)length, handle.Description.Info.FileSize - offset);
                    handle.Data.Position = (long)offset;
                    int done = 0;
                    while (done < wanted)
                    {
                        int got = handle.Data.Read(readBuffer, 0, Math.Min(readBuffer.Length, wanted - done));
                        if (got <= 0) throw new EndOfStreamException("Unexpected ext4 source EOF.");
                        Marshal.Copy(readBuffer, 0, IntPtr.Add(buffer, done), got);
                        done += got;
                    }
                    transferred = (uint)done;
                    return Ok;
                }
                catch (Exception ex) { transferred = 0; return MapError(ex); }
            }
        }

        public override int GetFileInfo(object fileNode, object fileDesc, out FsInfo info)
        {
            info = new FsInfo();
            lock (gate)
            {
                try { info = Handle(fileNode, fileDesc).Description.Info; return Ok; }
                catch (Exception ex) { return MapError(ex); }
            }
        }

        public override int Flush(object fileNode, object fileDesc, out FsInfo info)
        {
            // Read-only flush is a no-op; never forwards a flush or write to the raw source.
            if (fileNode == null && fileDesc == null) { info = new FsInfo(); return Ok; }
            return GetFileInfo(fileNode, fileDesc, out info);
        }

        public override int GetSecurity(object fileNode, object fileDesc, ref byte[] descriptor)
        {
            lock (gate)
            {
                try { Handle(fileNode, fileDesc); descriptor = SecurityDescriptor; return Ok; }
                catch (Exception ex) { return MapError(ex); }
            }
        }

        private List<Entry> Entries(OpenHandle handle)
        {
            if (!handle.Description.Directory) throw new DirectoryNotFoundException();
            if (handle.Entries != null) return handle.Entries;
            List<Entry> entries = new List<Entry>();
            string path = handle.Description.Path;
            if (path != "\\")
            {
                entries.Add(new Entry { Name = ".", Info = handle.Description.Info });
                entries.Add(new Entry { Name = "..", Info = Describe(Parent(path)).Info });
            }
            foreach (string fullPath in filesystem.GetFileSystemEntries(path))
            {
                string normalized = Normalize(fullPath);
                string name = Leaf(normalized);
                if (name.Length == 0 || name == "." || name == "..") continue;
                entries.Add(new Entry { Name = name, Info = Describe(normalized).Info });
            }
            entries.Sort(delegate(Entry a, Entry b) { return StringComparer.Ordinal.Compare(a.Name, b.Name); });
            handle.Entries = entries;
            return entries;
        }

        public override int ReadDirectory(object fileNode, object fileDesc, string pattern, string marker,
            IntPtr buffer, uint length, out uint transferred)
        {
            transferred = 0;
            lock (gate)
            {
                try
                {
                    Handle(fileNode, fileDesc);
                    return base.ReadDirectory(fileNode, fileDesc, pattern, marker, buffer, length, out transferred);
                }
                catch (Exception ex) { transferred = 0; return MapError(ex); }
            }
        }

        public override bool ReadDirectoryEntry(object fileNode, object fileDesc, string pattern, string marker,
            ref object context, out string fileName, out FsInfo info)
        {
            fileName = null;
            info = new FsInfo();
            lock (gate)
            {
                List<Entry> entries = Entries(Handle(fileNode, fileDesc));
                int index;
                if (context != null) index = (int)context;
                else
                {
                    index = 0;
                    if (marker != null)
                    {
                        int high = entries.Count;
                        while (index < high)
                        {
                            int middle = index + (high - index) / 2;
                            if (StringComparer.Ordinal.Compare(entries[middle].Name, marker) <= 0) index = middle + 1;
                            else high = middle;
                        }
                    }
                }
                if (index < 0 || index >= entries.Count) return false;
                context = index + 1;
                fileName = entries[index].Name;
                info = entries[index].Info;
                return true;
            }
        }

        public override int GetDirInfoByName(object fileNode, object fileDesc, string fileName,
            out string normalizedName, out FsInfo info)
        {
            normalizedName = null;
            info = new FsInfo();
            lock (gate)
            {
                try
                {
                    OpenHandle handle = Handle(fileNode, fileDesc);
                    if (!handle.Description.Directory) return NotDirectory;
                    if (fileName == null || fileName.IndexOfAny(new char[] { '\\', '/', ':' }) >= 0)
                        return InvalidParameter;
                    Description item = Describe(handle.Description.Path.TrimEnd('\\') + "\\" + fileName);
                    normalizedName = fileName;
                    info = item.Info;
                    return Ok;
                }
                catch (Exception ex) { return MapError(ex); }
            }
        }

        public override int SetVolumeLabel(string label, out VolumeInfo info)
        { info = new VolumeInfo(); return ReadOnly; }
        public override int Create(string name, uint options, uint access, uint attributes, byte[] descriptor,
            ulong allocationSize, out object node, out object handle, out FsInfo info, out string normalizedName)
        { node = handle = null; info = new FsInfo(); normalizedName = null; return ReadOnly; }
        public override int CreateEx(string name, uint options, uint access, uint attributes, byte[] descriptor,
            ulong allocationSize, IntPtr extraBuffer, uint extraLength, bool reparse,
            out object node, out object handle, out FsInfo info, out string normalizedName)
        { node = handle = null; info = new FsInfo(); normalizedName = null; return ReadOnly; }
        public override int Overwrite(object node, object handle, uint attributes, bool replace,
            ulong allocationSize, out FsInfo info)
        { info = new FsInfo(); return ReadOnly; }
        public override int OverwriteEx(object node, object handle, uint attributes, bool replace,
            ulong allocationSize, IntPtr ea, uint eaLength, out FsInfo info)
        { info = new FsInfo(); return ReadOnly; }
        public override int Write(object node, object handle, IntPtr buffer, ulong offset, uint length,
            bool append, bool constrained, out uint transferred, out FsInfo info)
        { transferred = 0; info = new FsInfo(); return ReadOnly; }
        public override int SetBasicInfo(object node, object handle, uint attributes, ulong creation,
            ulong access, ulong write, ulong change, out FsInfo info)
        { info = new FsInfo(); return ReadOnly; }
        public override int SetFileSize(object node, object handle, ulong size, bool allocation, out FsInfo info)
        { info = new FsInfo(); return ReadOnly; }
        public override int CanDelete(object node, object handle, string name) { return ReadOnly; }
        public override int SetDelete(object node, object handle, string name, bool delete) { return ReadOnly; }
        public override int Rename(object node, object handle, string name, string newName, bool replace)
        { return ReadOnly; }
        public override int SetSecurity(object node, object handle, AccessControlSections sections, byte[] descriptor)
        { return ReadOnly; }
        public override int SetReparsePoint(object node, object handle, string name, byte[] data)
        { return ReadOnly; }
        public override int DeleteReparsePoint(object node, object handle, string name, byte[] data)
        { return ReadOnly; }
        public override int SetEa(object node, object handle, IntPtr ea, uint length, out FsInfo info)
        { info = new FsInfo(); return ReadOnly; }
        public override int SetEaEntry(object node, object handle, ref object context, string name, byte[] value, bool needEa)
        { return ReadOnly; }
        public override int Control(object node, object handle, uint code, IntPtr input, uint inputLength,
            IntPtr output, uint outputLength, out uint transferred)
        { transferred = 0; return NotSupported; }

        public void Dispose()
        {
            lock (gate)
            {
                if (disposed) return;
                disposed = true;
                Exception failure = null;
                foreach (OpenHandle handle in handles)
                {
                    handle.Closed = true;
                    try { if (handle.Data != null) handle.Data.Dispose(); }
                    catch (Exception ex) { if (failure == null) failure = ex; }
                    handle.Data = null;
                    handle.Entries = null;
                }
                handles.Clear();
                if (failure != null) throw new IOException("Unable to close an ext4 read handle.", failure);
            }
        }
    }
}
