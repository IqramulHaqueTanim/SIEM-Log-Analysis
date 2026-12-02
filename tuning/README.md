# Alert Tuning and False Positive Reduction

## Case Study: `SOC-04` (Local Admin Account Creation)

### Before Tuning
The first version of `SOC-04` searched for all Windows Security `4720` (user created) and `4732` (member added to local group) events:

```spl
index=windows sourcetype="WinEventLog:Security" (EventCode=4720 OR EventCode=4732)
| table _time, host, EventCode, Account_Name, Group_Name, Member_Name
```

This returned 11 events in 24 hours. Nine of them were false positives caused by:
1. Windows OS setup activity from machine accounts ending in `$` (`MINWINPC$`, `WIN-R1MRT4TF637$`, `DESKTOP-56N78RC$`).
2. Changes to non-admin groups (`Users`, `IIS_IUSRS`, `Performance Monitor Users`).
3. An empty `Member_Name` column because `WinEventLog:Security` places both the actor and target account inside the multi-value `Account_Name` field.

![Before Tuning](../images/tuning-01-before.png)

### After Tuning
Three changes were made to remove the noise:
1. Limited `EventCode=4732` to `Group_Name="Administrators"`.
2. Split `Account_Name` into `actor` and `target_account` using `mvindex()`.
3. Filtered out machine accounts (`NOT like(actor, "%$")`) and replaced empty `Group_Name` values with `N/A`.

```spl
index=windows sourcetype="WinEventLog:Security" (EventCode=4720 OR (EventCode=4732 Group_Name="Administrators"))
| eval actor=mvindex(Account_Name, 0), target_account=mvindex(Account_Name, 1)
| where NOT like(actor, "%$")
| fillnull value="N/A" Group_Name
| table _time, host, EventCode, actor, target_account, Group_Name
```

### Result
- Total rows dropped from 11 to 2 (81.8% fewer alerts (all 9 false positives removed)).
- Both simulated attack events remained visible: `target` creating `backdoor_test` (`4720`), followed 134 ms later by a 4732 Administrators group addition.

![After Tuning](../images/detection-04-local-admin-creation.png)
