Supported Devices
*****************

Support Matrix
==============

The table below lists what devices and features are supported for each device.

* ``✓`` - supported by the firmware and implemented in HWI
* ``✗`` - supported by the firmware and not implemented in HWI
* ``―`` - not supported by the firmware

Trezor Safe 7 foundation support
--------------------------------

Trezor Safe 7 uses Trezor Host Protocol (THP) and is handled through the
official ``trezorlib`` package. The initial implementation supports USB via
WebUSB or Trezor Bridge, silent discovery, host pairing, and firmware version
retrieval. BLE and wallet operations are not yet supported, so Safe 7 is not
included in the full support matrix below.

An unpaired Safe 7 is reported by ``enumerate`` with
``"needs_pairing": true``. If the device is locked or its credential store
cannot be read without potentially prompting, enumeration includes an error
and omits ``needs_pairing`` because the pairing state is unknown. Windows
Credential Manager and the private Unix file allow silent reads; other native
keyrings are accessed by explicit commands such as ``getversion``.
Enumeration does not delete credentials. Pair a device explicitly with::

  hwi -t trezor -d <path> -i pair

Alternatively, ``-i getversion`` pairs automatically before retrieving the
version. Once a pairing credential has been persisted, ``getversion`` no
longer needs ``-i``. Remove the credential with::

  hwi -t trezor -d <path> forgetpairing

Pairing credentials are stored in a native OS keyring when one is available.
On headless Unix, HWI can instead use a private file with enforced ``0700``
directory and ``0600`` file permissions, after showing a one-time warning. If
neither backend is available, the pairing is kept only for the current
command.

Full support matrix
-------------------

+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Feature \\ Device                  | Ledger Nano X | Ledger Nano S | Trezor One   | Trezor Model T, Safe 3, Safe 5 | BitBox01 | BitBox02 | KeepKey | Coldcard | Blockstream Jade |
+====================================+===============+===============+==============+================================+==========+==========+=========+==========+==================+
| Support Planned                    | ✓             | ✓             | ✓            | ✓                              | ✓        | ✓        | ✓       | ✓        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Implemented                        | ✓             | ✓             | ✓            | ✓                              | ✓        | ✓        | ✓       | ✓        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| xpub retrieval                     | ✓             | ✓             | ✓            | ✓                              | ✓        | ✓        | ✓       | ✓        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Message Signing                    | ✓             | ✓             | ✓            | ✓                              | ✓        | ✓        | ✓       | ✓        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Device Setup                       | ―             | ―             | ✓            | ✓                              | ✓        | ✓        | ✓       | ―        | ―                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Device Wipe                        | ―             | ―             | ✓            | ✓                              | ✓        | ✓        | ✓       | ―        | ―                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Device Recovery                    | ―             | ―             | ✓            | ✓                              | ―        | ✓        | ✓       | ―        | ―                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Device Backup                      | ―             | ―             | ―            | ―                              | ✓        | ✓        | ―       | ✓        | ―                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| P2PKH Inputs                       | ✓             | ✓             | ✓            | ✓                              | ✓        | ―        | ✓       | ✓        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| P2SH-P2WPKH Inputs                 | ✓             | ✓             | ✓            | ✓                              | ✓        | ✓        | ✓       | ✓        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| P2WPKH Inputs                      | ✓             | ✓             | ✓            | ✓                              | ✓        | ✓        | ✓       | ✓        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| P2SH Multisig Inputs               | ✓             | ✓             | ✓            | ✓                              | ✓        | ―        | ✓       | ✓        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| P2SH-P2WSH Multisig Inputs         | ✓             | ✓             | ✓            | ✓                              | ✓        | ✓        | ✓       | ✓        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| P2WSH Multisig Inputs              | ✓             | ✓             | ✓            | ✓                              | ✓        | ✓        | ✓       | ✓        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Bare Multisig Inputs               | ✓             | ✓             | ―            | ―                              | ✓        | ―        | ―       | ―        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Taproot Inputs                     | ✓*            | ✓*            | ✓*           | ✓*                             |  ―       | ―        | ―       | ―        | ―                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Arbitrary scriptPubKey Inputs      | ✓             | ✓             | ―            | ―                              | ✓        | ―        | ―       | ―        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Arbitrary redeemScript Inputs      | ✓             | ✓             | ―            | ―                              | ✓        | ―        | ―       | ―        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Arbitrary witnessScript Inputs     | ✓             | ✓             | ―            | ―                              | ✓        | ―        | ―       | ―        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Non-wallet inputs                  | ✓             | ✓             | ✗\ :sup:`1`  | ✗\ :sup:`2`                    | ✓        | ―        | ✓       | ✓        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Mixed Segwit and Non-Segwit Inputs | ―             | ―             | ✓            | ✓                              | ✓        | ✓        | ✓       | ✓        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+
| Display on device screen           | ✓             | ✓             | ✓            | ✓                              | ―        | ✓        | ✓       | ✓        | ✓                |
+------------------------------------+---------------+---------------+--------------+--------------------------------+----------+----------+---------+----------+------------------+

* 1 - Support removed for devices with firmware 1.10.6 and greater.
* 2 - Support removed for devices with firmware 2.4.4 and greater.

\* There are some caveats. See the `sign_tx` for these devices.

Support Policy
================

For a device to be supported by HWI, it must:

* Use open source firmware as much as possible

  * Entirely closed source devices will be rejected
  * Devices may have closed source firmware components if required to under a NDA (e.g. a secure element with NDA)

* Publicly documented communication protocol

  * It is preferred to both document the protocol and provide a Python library for using it
  * The library, with its own documentation, can suffice as "publicly documented"

* Either (but preferably both):

  * A simulator/emulator is available for automated tests to be run
  * A promise to maintain and support from the vendor:

Device support may be dropped:

* If promised vendor maintenance and support disappears

  * If there are continuous issues with the device and the vendor has failed to provide support and updates

* If the device no longer receives security updates and there are known vulnerabilities and issues

Device APIs
===========

.. automodule:: hwilib.devices.ledger
   :members:
.. automodule:: hwilib.devices.trezor
   :members:
.. automodule:: hwilib.devices.digitalbitbox
   :members:
.. automodule:: hwilib.devices.bitbox02
   :members:
.. automodule:: hwilib.devices.keepkey
   :members:
.. automodule:: hwilib.devices.coldcard
   :members:
.. automodule:: hwilib.devices.jade
   :members:
