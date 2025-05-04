# GPO(Group Policy Objects)

---

## 그거
커버로스 기본 정책 확인
Get-ADDefaultDomainPasswordPolicy
 -> Kerberos Preauthentication가 활성화되지 않은 경우 DoesNotRequirePreAuth 설정이 된 계정이 있을 수 있음


\

• 기본 도메인 정책 – 비밀번호 정책, 계정 잠금 정책, 케베로스 정책의 세 가지 주요 영역에 대해 도메인의 모든 사용자와 컴퓨터를 위한 기준 설정을 수립합니다.

• 기본 도메인 컨트롤러 정책 – 도메인의 모든 도메인 컨트롤러에 대한 기준 보안 및 감사 설정을 수립합니다.





혼란스러운 부분은 여기가 끝이 아닙니다. 다양한 GPO의 설정은 서로 겹치거나 충돌할 수도 있습니다. 기본적으로 GPO는 다음과 같은 순서대로 처리되는데, 뒤에 나오는 GPO가 앞의 설정을 덮어씁니다.

1. 로컬(개별 컴퓨터)

2. 사이트

3. 도메인

4. 조직 단위


그러나 다음과 같은 방법으로 특정 도메인, 사이트 또는 OU에 GPO가 적용되는 방식을 직접 관리할 수 있습니다.

• 링크 순서 변경 – 링크 순서가 가장 낮은 GPO가 마지막에 처리되므로 우선권은 가장 높고 충돌이 있는 경우 이전 GPO의 설정을 덮어씁니다.

• 상속 차단 – 기본적으로 하위 OU는 상위 OU로부터 모든 GPO를 상속받지만 이 상속을 차단할 수 있습니다.

• GPO 링크 강제 적용 – 기본적으로 상위 OU의 설정은 하위 OU에 연결된 GPO의 충돌하는 설정에 의해 덮어써지지만 GPO 링크를 강제(Enforced)로 설정해서 이 동작을 무효화할 수 있습니다.

• GPO 링크 비활성화 – 기본적으로 모든 GPO 링크에 대한 처리가 활성화됩니다. 그러나 특정 컨테이너의 GPO 링크를 비활성화하면 해당 컨테이너에 대한 GPO 적용을 차단할 수 있습니다.



이와 같은 복잡함으로 인해 특정 사용자 또는 컴퓨터에 어느 정책이 실제로 적용되는지, 즉 정책 결과 집합(Resultant Set of Policy: RSoP)을 파악하기가 매우 어려울 수 있습니다. 마이크로소프트는 RSoP 보고서를 생성하는 GPResult라는 명령줄 툴을 제공합니다. (이전의 rsop.msc 툴은 지원이 중단됩니다.)




`gpresult /USER "contoso\JohnDoe" /R`



Get-ADObject -SearchBase "CN=Resultant Set of Policy,CN=System,DC=contoso,DC=com" -LDAPFilter "(objectClass=*)"

$UserDN = "CN=JohnDoe,OU=IT,DC=contoso,DC=com"
Get-ADObject -LDAPFilter "(objectClass=rsopPolicySetting)" -SearchBase $UserDN


$ComputerDN = "CN=WS01,OU=Computers,DC=contoso,DC=com"
Get-ADObject -LDAPFilter "(objectClass=rsopPolicySetting)" -SearchBase $ComputerDN



- 모든 GPO 확인

`Get-ADObject -SearchBase "DC=htb,DC=local" -LDAPFilter "(objectClass=groupPolicyContainer)"`

`Get-ADObject -LDAPFilter "(objectClass=groupPolicyContainer)" -SearchBase "CN=Policies,CN=System,DC=contoso,DC=com" | Select Name,DistinguishedName`

```
Name               DistinguishedName
----               -----------------
Default Domain Policy    CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=contoso,DC=com
IT Policy               CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=contoso,DC=com
```



권한

`(Get-Acl "AD:DC=htb,DC=local").Access | Format-Table IdentityReference,AccessControlType,ActiveDirectoryRights`

`(Get-Acl "AD:CN=svc-alfresco,OU=Service Accounts,DC=htb,DC=local").Access | Format-Table IdentityReference,AccessControlType,ActiveDirectoryRights`

- WriteDacl 권한 확인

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


# 관리자 목록 확인
Get-ADGroupMember -Identity "Administrators"


Get-ADObject -Filter * -Properties nTSecurityDescriptor | ForEach-Object { (Get-Acl -Path "AD:$($_.DistinguishedName)").Access | Where-Object { $_.IdentityReference -match $UserOrGroup } }


# 비밀번호 가져오기
Get-ADComputer -Filter * -Property 'ms-Mcs-AdmPwd'