# GPO(Group Policy Objects)

---

## 개요
- 기본 도메인 정책 : 비밀번호 정책, 계정 잠금 정책, 케베로스 정책의 세 가지 주요 영역에 대해 도메인의 모든 사용자와 컴퓨터를 위한 기준 설정을 수립
- 기본 도메인 컨트롤러 정책 : 도메인의 모든 도메인 컨트롤러에 대한 기준 보안 및 감사 설정을 수립


## GPO의 적용

### 적용 순서
GPO는 `컴퓨터(로컬)`, `사이트`, `도메인`, `조직 단위(OU)` 순서로 정책이 적용된다. 이 때, 이후 적용되는 정책이 앞의 정책을 덮어씌우며, OU는 계충구조에 따라 정책이 상속될 수 있다. 이렇게 구성된 최종 정책을 RSoP(Resultant Set of Policy) 라고 한다.



### 적용 순서 변경
- 링크 순서 변경 : 링크 순서가 가장 낮은 GPO가 마지막에 처리되므로 우선권은 가장 높고 충돌이 있는 경우 이전 GPO의 설정을 덮어씁니다.
- 상속 차단 : 하위 OU가 상위 OU로부터 정책을 상속받지 않도록 차단한다.
- GPO 연결(Link) 강제 적용 : 대상 개체에 특정 GPO를 강제로 연결한다.
- 루프백 처리 : 특정 컴퓨터에 로그인하는 모든 사용자에게 GPO를 적용한다.

### RSoP 확인
`gpresult /USER "contoso\JohnDoe" /R`

---

## GPO 확인

### 커버로스 기본 정책 확인
`Get-ADDefaultDomainPasswordPolicy` :  Kerberos Preauthentication가 활성화되지 않은 경우 DoesNotRequirePreAuth 설정이 된 계정이 있을 수 있음



<details>
<summary>임시</summary>

```
Get-ADObject -SearchBase "CN=Resultant Set of Policy,CN=System,DC=contoso,DC=com" -LDAPFilter "(objectClass=*)"

$UserDN = "CN=JohnDoe,OU=IT,DC=contoso,DC=com"
Get-ADObject -LDAPFilter "(objectClass=rsopPolicySetting)" -SearchBase $UserDN


$ComputerDN = "CN=WS01,OU=Computers,DC=contoso,DC=com"
Get-ADObject -LDAPFilter "(objectClass=rsopPolicySetting)" -SearchBase $ComputerDN
```
</details>


### 모든 GPO 확인

`Get-ADObject -SearchBase "DC=htb,DC=local" -LDAPFilter "(objectClass=groupPolicyContainer)"`


### 특정 DN의 GPO 확인

`Get-ADObject -LDAPFilter "(objectClass=groupPolicyContainer)" -SearchBase "CN=Policies,CN=System,DC=contoso,DC=com" | Select Name,DistinguishedName`

```
Name               DistinguishedName
----               -----------------
Default Domain Policy    CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=contoso,DC=com
IT Policy               CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=contoso,DC=com
```

### 권한 확인

`(Get-Acl "AD:DC=htb,DC=local").Access | Format-Table IdentityReference,AccessControlType,ActiveDirectoryRights`

`(Get-Acl "AD:CN=svc-alfresco,OU=Service Accounts,DC=htb,DC=local").Access | Format-Table IdentityReference,AccessControlType,ActiveDirectoryRights`


### WriteDacl 권한 확인

  `(Get-Acl  "AD:CN=svc-alfresco,OU=Service Accounts,DC=htb,DC=local").Access | Where-Object { $_.ActiveDirectoryRights -match "WriteDacl" }`

  ```
  ActiveDirectoryRights : CreateChild, DeleteChild, Self, WriteProperty, ExtendedRight, Delete, GenericRead, WriteDacl, WriteOwner
  InheritanceType       : None
  ObjectType            : 00000000-0000-0000-0000-000000000000
  InheritedObjectType   : 00000000-0000-0000-0000-000000000000
  ObjectFlags           : None
  AccessControlType     : Allow
  IdentityReference     : BUILTIN\Administrators
  IsInherited           : False
  InheritanceFlags      : None
  PropagationFlags      : None
  
  ActiveDirectoryRights : CreateChild, DeleteChild, Self, WriteProperty, ExtendedRight, GenericRead, WriteDacl, WriteOwner
  InheritanceType       : None
  ObjectType            : 00000000-0000-0000-0000-000000000000
  InheritedObjectType   : 00000000-0000-0000-0000-000000000000
  ObjectFlags           : None
  AccessControlType     : Allow
  IdentityReference     : HTB\Domain Admins
  IsInherited           : False
  InheritanceFlags      : None
  PropagationFlags      : None
  
  ActiveDirectoryRights : CreateChild, DeleteChild, Self, WriteProperty, ExtendedRight, GenericRead, WriteDacl, WriteOwner
  InheritanceType       : None
  ObjectType            : 00000000-0000-0000-0000-000000000000
  InheritedObjectType   : 00000000-0000-0000-0000-000000000000
  ObjectFlags           : None
  AccessControlType     : Allow
  IdentityReference     : HTB\Enterprise Admins
  IsInherited           : False
  InheritanceFlags      : None
  PropagationFlags      : None
  
  ActiveDirectoryRights : WriteDacl
  InheritanceType       : Descendents
  ObjectType            : 00000000-0000-0000-0000-000000000000
  InheritedObjectType   : bf967a9c-0de6-11d0-a285-00aa003049e2
  ObjectFlags           : InheritedObjectAceTypePresent
  AccessControlType     : Allow
  IdentityReference     : HTB\Exchange Trusted Subsystem
  IsInherited           : False
  InheritanceFlags      : ContainerInherit
  PropagationFlags      : InheritOnly
  ```


### 관리자 목록 확인
`Get-ADGroupMember -Identity "Administrators"`

`Get-ADObject -Filter * -Properties nTSecurityDescriptor | ForEach-Object { (Get-Acl -Path "AD:$($_.DistinguishedName)").Access | Where-Object { $_.IdentityReference -match $UserOrGroup } }`

### 비밀번호 가져오기
`Get-ADComputer -Filter * -Property 'ms-Mcs-AdmPwd'`