# Plasma Firewall KCM

This is the repository for the Plasma Firewall KCM.

# Requirements
Plasma Firewall has few dependencies, mainly from Qt and KDE Frameworks.

Currently the list of Dependencies include:
- KDE Config, CoreAddons, KCMUtils, I18n and Auth frameworks
- Qt Core, Qml, Quick, DBus and Test modules
- UFW or Firewalld

**To setup the environment first time for any project in KDE you can have a look at [here](https://community.kde.org/Get_Involved/development)**



## Building the Project
The next step is to get Plasma Firewall sources and build them.

```bash
cd plasma-firewall
mkdir build
cd build
cmake -DCMAKE_BUILD_TYPE=Release -DLIB_INSTALL_DIR=lib -DKDE_INSTALL_USE_QT_SYS_PATHS=ON ../
make
```
The following command will install Plasma Firewall system wide.

```bash
sudo make install
```
## Issues
Plasma Firewall is open to any contribution and feedback. If you find problems with the contents of this repository please create an issue.

## Contributing and Getting Involved
Development can be followed on [Plasma Firewall tasks board](https://invent.kde.org/plasma/plasma-firewall/-/boards). Code contributions have to be submitted via [GitLab](https://invent.kde.org/plasma/plasma-firewall). You can follow generic user instructions for [GitLab and a merge request workflow](https://community.kde.org/Infrastructure/GitLab).

## License
SPDX-License-Identifier: BSD-3-Clause
SPDX-FileCopyrightText: 2020 Tomaz Canabrava tcanabrava@kde.org

