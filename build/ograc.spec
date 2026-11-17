Name:ograc
Version:1.0.0
Release:00
%if 0%{?_disable_autoreqprov}
AutoReqProv:no
%endif
License:#None
Group:Applications/Productivity
Source:ograc.tar.gz
Summary:ograc service
BuildRoot:%{_tmppath}/%{name}-%{version}-%{release}-root
Vendor:Huawei Technologies Co., Ltd
%define user_path /opt/ograc/image
%define __os_install_post %{nil}


%description
This package include:
ServiceTool ograc module

%prep
%setup -c -n %{name}-%{version}

%install
install -d $RPM_BUILD_ROOT%{user_path}/
cp -a * $RPM_BUILD_ROOT%{user_path}/

%clean
[ "$RPM_BUILD_ROOT" != "/" ] && rm -rf $RPM_BUILD_ROOT
rm -rf $RPM_BUILD_DIR/%{name}-%{version}

%post
chmod +x -R %{user_path}

%files
%defattr(-,root,root)
%{user_path}