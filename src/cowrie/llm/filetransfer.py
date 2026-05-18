# Copyright (c) 2009-2014 Upi Tamminen <desaster@gmail.com>
# See the COPYRIGHT file for more information

"""
This module contains ...
"""

from __future__ import annotations

import os
from time import time
from pathlib import Path

from twisted.conch.interfaces import ISFTPFile, ISFTPServer
from twisted.conch.ssh import filetransfer
from twisted.python import log
from twisted.python.compat import nativeString
from zope.interface import implementer
from twisted.conch.ssh.filetransfer import FXF_WRITE

from cowrie.core.config import CowrieConfig

from cowrie.canarytoken.tokenhandler import get_or_generate_tokens
from cowrie.llm.gethomedirectory import get_home_directory



def default_file_attributes(size: int) -> dict:
    """
    Simple helper function to return sensible file attributes.
    """
    current_time = int(time())
    return {"size": size, "uid": 0, "gid": 0,
            "permissions": 0o100644,  # rw-r--r--
            "atime": current_time, "mtime": current_time}

def default_directory_attributes() -> dict:
    """
    Simple helper function to return sensible directory attributes.
    """
    current_time = int(time())
    return {"size": 4096, "uid": 0, "gid": 0,
            "permissions": 0o40755,  # rwxr-xr-x
            "atime": current_time, "mtime": current_time}

def error_no_such_file(path: str):
    """
    File not found exception fromo Twisted
    """
    raise filetransfer.SFTPError(filetransfer.FX_NO_SUCH_FILE, f"{path}: No such file")

def error_read_only(*args, **kwargs):
    """
    Read only error from Twisted
    """
    raise filetransfer.SFTPError(filetransfer.FX_PERMISSION_DENIED, "Read-only")



@implementer(ISFTPFile)
class LLMSFTPFile:
    """
    SFTPTFile
    """

    bytesReceivedLimit: int = CowrieConfig.getint(
        "honeypot", "download_limit_size", fallback=0
    )

    def __init__(self, content):
        self.content = content
    
    def close(self):
        """
        When SFTP transfer finishes.
        """
        pass

    def readChunk(self, offset: int, length: int) -> bytes:
        """
        Read a chunk of data via SFTP (copied from Krajčík (2025))
        """
        return self.content[offset : offset + length]

    def writeChunk(self, offset: int, data: bytes) -> None:
        """
        Used when uploading a file. We are not doing this.
        """
        error_read_only()

    def getAttrs(self):
        """
        Returns the file attributes
        """
        file_size = len(self.content)
        return default_file_attributes(file_size)
    

    def setAttrs(self, attrs):
        """
        Used when uploading files. Not used.
        """
        pass
        #raise NotImplementedError


class CowrieSFTPDirectory:
    """
    Do we need this?
    """
    pass


@implementer(ISFTPServer)
class SFTPServerForCowrieUser:
    def __init__(self, avatar):
        """
        This seems to be the entry point for SFTP connections.
        We need to add Canarytoken creation here so attackers can pull Canarytokens
        via scp.

        This is a very simple SFTP server for the LLM-backend.
        This constructor generates the Canarytokens as necessary
        """
        self.avatar = avatar
        self.home_directory = get_home_directory(avatar.username)
        self.transport_id: str = ""

        try:
            transport = self.avatar.conn.transport
            self.transport_id = str(transport.transportId)

        except Exception as e:
            log.msg(f"LLM: Couldn't extract session info in sftp: {e}")
        

        self.file_location_mapping = dict()
        if CowrieConfig.getboolean('canarytoken', 'enabled'):
            # Generate all the Canarytokens (or get them from disk)
            all_tokens = get_or_generate_tokens(
                avatar.real_ip, self.transport_id, self.home_directory, skip_types=["Word"]
            )

            for _, token_info in all_tokens.items():
                token_value = token_info["content"]
                token_path = token_info["path"]
                if isinstance(token_value, str):
                    token_value = token_value.encode("utf-8")
                
                self.file_location_mapping[token_path] = token_value
            

    def _absPath(self, path):
        """
        Absolute Path from a relative SFTP path.
        Re-used from Krajčík (2025).
        """
        home = self.home_directory
        return os.path.abspath(os.path.join(nativeString(home), nativeString(path)))

    def _setAttrs(self, path, attrs):
        """
        Not required, we are not allowing uploads in this mode
        """
        error_read_only()

    def _getAttrs(self, s):
        """
        Not implemented in paper - Do we even need this?
        """
        raise NotImplementedError("Todo")
    
    def gotVersion(self, otherVersion, extData):
        """
        Re-used from Krajčík (2025).
        """
        return {}

    def openFile(self, filename, flags, attrs):
        log.msg(f"LLM SFTP openFile: {filename}")
        file_path = self._absPath(filename)

        if flags & FXF_WRITE:  # Log write attempts, then return error
            log.msg(
                eventid="cowrie.session.file_upload",
                format="Session ID [%(session_id)s] attempted to upload file in LLM mode [%(filepath)s]",
                session_id=self.transport_id,
                filepath=file_path,
                filename=os.path.basename(file_path),
            )
            error_read_only()
        elif not file_path in self.file_location_mapping:  # Only allow Canarytokens
            log.msg(  # Writing an entry to the log.json file.
                eventid="cowrie.file.download_attempt",
                format="Session ID [%(session_id)s] attempted to download file [%(filepath)s]",
                session_id=self.transport_id,
                filepath=file_path
            )
            
            error_no_such_file(file_path)
        else:

            # This is the approach as done by Krajčík (2025):
            # return CowrieSFTPFile(self, self._absPath(filename), flags, attrs)
            # We are re-using this as much as possible
            
            log.msg(  # Writing an entry to the log.json file.
                eventid="cowrie.file.download",
                format="Session ID [%(session_id)s] downloaded file in LLM Mode [%(filepath)s]",
                session_id=self.transport_id,
                filepath=file_path
            )

            content_of_file = self.file_location_mapping[file_path]

            return LLMSFTPFile(content_of_file)
    
    def removeFile(self, filename):
        log.msg(f"SFTP removeFile: {filename}")
        error_read_only()

    def renameFile(self, oldpath, newpath):
        log.msg(f"SFTP renameFile: {oldpath} {newpath}")
        error_read_only()

    def makeDirectory(self, path, attrs):
        log.msg(f"SFTP makeDirectory: {path}")
        error_read_only()

    def removeDirectory(self, path):
        log.msg(f"SFTP removeDirectory: {path}")
        error_read_only()

    def openDirectory(self, path):
        log.msg(f"SFTP OpenDirectory: {path}")
        error_read_only()

    def getAttrs(self, path, followLinks):
        """
        
        """
        requested_path_absolute = self._absPath(path)
        
        # If it's a Canarytoken file -> Pass attributes
        if requested_path_absolute in self.file_location_mapping:
            file_size = len(self.file_location_mapping[requested_path_absolute])
            return default_file_attributes(file_size)
        
        # Checking if the path requested is a parent folder of the Canarytoken
        # https://stackoverflow.com/questions/68991483/using-pathlib-path-how-to-efficiently-check-if-a-directory-resides-anywhere-und
        req_path = Path(requested_path_absolute)
        for token_path in self.file_location_mapping:
            check_path = Path(token_path)
            if check_path.is_relative_to(req_path):
                return default_directory_attributes()

        # Logging of downloading files needs to be done here.
        log.msg(
            eventid="cowrie.file.download_attempt",
            format="Session ID [%(session_id)s] attempted to get status of nonexistent file [%(filepath)s]",
            session_id=self.transport_id,
            filepath=requested_path_absolute,
        )
        return error_no_such_file(path)


    def setAttrs(self, path, attrs):
        """
        Setting attributes
        """
        log.msg(f"SFTP setAttrs: {path}")
        error_read_only()

    def readLink(self, path):
        log.msg(f"SFTP readLink: {path}")
        error_read_only()

    def makeLink(self, linkPath, targetPath):
        log.msg(f"SFTP makeLink: {linkPath} {targetPath}")
        error_read_only()

    def realPath(self, path):
        """
        Called by SFTP during connection initialization
        """
        return self._absPath(path)

    def extendedRequest(self, extName, extData):
        raise NotImplementedError
