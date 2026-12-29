# Copyright (c) 2026 Huawei Technologies Co., Ltd.
# oGRAC is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of the License at:
#          http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.

import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

INSTALL_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "install"))
sys.path.insert(0, INSTALL_DIR)
import install as install_module
from install import Installer, SslCertConstructor

RSA_START = "-----BEGIN RSA " + "PRIVATE KEY-----"
RSA_END = "-----END RSA " + "PRIVATE KEY-----"
PKCS8_START = "-----BEGIN ENCRYPTED " + "PRIVATE KEY-----"
PKCS8_END = "-----END ENCRYPTED " + "PRIVATE KEY-----"


class SslKeyVerificationTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="issue619_ssl_key_")

    def tearDown(self):
        shutil.rmtree(self.tmp_dir)

    def write_key(self, content):
        path = os.path.join(self.tmp_dir, "key.pem")
        with open(path, "w") as key_file:
            key_file.write(content)
        return path

    def test_accepts_openssl1_and_openssl3_encrypted_formats_issue_619(self):
        formats = (
            RSA_START + "\nProc-Type: 4,ENCRYPTED\npayload\n" + RSA_END + "\n",
            PKCS8_START + "\npayload\n" + PKCS8_END + "\n",
        )
        for content in formats:
            with self.subTest(header=content.splitlines()[0]):
                SslCertConstructor.verify_ssl_key(self.write_key(content))

    def test_rejects_invalid_encrypted_key_markers(self):
        invalid_contents = (
            RSA_START + "\npayload\n" + RSA_END + "\n",
            PKCS8_START + "\npayload\n" + RSA_END + "\n",
        )
        for content in invalid_contents:
            with self.subTest(header=content.splitlines()[0]):
                with self.assertRaises(ValueError):
                    SslCertConstructor.verify_ssl_key(self.write_key(content))

    def test_factor_files_are_created_before_database_startup_issue_619(self):
        installer = Installer.__new__(Installer)
        installer.close_ssl = False
        installer.ssl_path = os.path.join(self.tmp_dir, "ssl")
        installer.option = installer.INS_ALL
        installer.get_ogencrypt_keys = mock.Mock(return_value=("sql-factor", "sql-work"))
        installer.get_ogencrypt_keys_and_file = mock.Mock(return_value=("factor", "work"))
        installer.encrypt_ssl_key_passwd = mock.Mock(return_value="cipher")
        installer.set_ssl_conf = mock.Mock()
        installer.set_ssl_env = mock.Mock()
        installer._change_ssl_cert_owner = mock.Mock()
        constructor = mock.Mock()
        constructor.passwd = "plain"
        with mock.patch.object(install_module.g_opts, "log_file", os.path.join(self.tmp_dir, "install.log")), mock.patch.object(
            install_module, "SslCertConstructor", return_value=constructor
        ):
            installer.update_ssl_conf()
        installer.get_ogencrypt_keys_and_file.assert_called_once_with()
        installer.get_ogencrypt_keys.assert_not_called()
    def test_factor_file_generation_never_runs_as_root_issue_619(self):
        installer = Installer.__new__(Installer)
        installer.user = "ograc619"
        installer.group = "ograc619"
        installer.installPath = "/home/ograc619/install"
        installer.data = self.tmp_dir
        with mock.patch.object(install_module.g_opts, "log_file", os.path.join(self.tmp_dir, "install.log")), mock.patch.object(
            install_module.g_opts, "install_user_privilege", "withoutroot"
        ), mock.patch.object(
            install_module.os, "getuid", return_value=0
        ), mock.patch.object(
            install_module, "_exec_popen", return_value=(0, "Key: factor\nWorkKey: work", "")
        ) as execute, mock.patch.object(install_module.os, "chown"), mock.patch.object(
            install_module.os, "chmod"
        ), mock.patch.object(install_module.shutil, "copy"), mock.patch.object(
            install_module.pwd, "getpwnam", return_value=mock.Mock(pw_uid=1)
        ), mock.patch.object(install_module.grp, "getgrnam", return_value=mock.Mock(gr_gid=1)):
            installer.get_ogencrypt_keys_and_file()
        command = execute.call_args.args[0]
        self.assertTrue(command.startswith("su - 'ograc619'"))
        self.assertTrue(os.path.isdir(os.path.join(self.tmp_dir, "dbs")))


if __name__ == "__main__":
    unittest.main()
