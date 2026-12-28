import { describe, expect, it } from 'vitest';
import { insertRule, normalizeStoredRules, normalizeRuleValue, rulesOverlap } from '../src/utils/appPolicies';
describe('app/service policies', () => {
  it('migrates legacy enabled selection to VPN and preserves DIRECT/disabled rules', () => {
    expect(normalizeStoredRules([{id:'1',kind:'app',value:' app.exe ',enabled:true},{id:'2',kind:'service',value:'DedicatedSvc',enabled:false,policy:'DIRECT'}])).toEqual([{id:'1',kind:'app',value:'app.exe',enabled:true,policy:'VPN',schemaVersion:2},{id:'2',kind:'service',value:'DedicatedSvc',enabled:false,policy:'DIRECT',schemaVersion:2}]);
  });
  it('keeps distinct absolute paths and rejects overlapping name/path opposite policies', () => {
    let rules = insertRule([], 'app', 'C:\\A\\app.exe', 'VPN', '1');
    rules = insertRule(rules, 'app', 'D:\\B\\app.exe', 'DIRECT', '2');
    expect(rules).toHaveLength(2);
    expect(() => insertRule(rules, 'app', 'APP.EXE', 'DIRECT', '3')).toThrow('RULE_CONFLICT');
    expect(() => insertRule(rules, 'app', 'c:/a/APP.EXE', 'DIRECT', '4')).toThrow('RULE_CONFLICT');
  });
  it('keeps typed executable names explicit and never widens a versioned updater path', () => {
    for (const policy of ['VPN', 'DIRECT'] as const) {
      for (const name of ['Discord.exe', 'Update.exe', 'updater_launcher.exe', 'Мой, клиент.exe']) {
        const rule = insertRule([], 'app', name, policy, 'manual');
        expect(normalizeStoredRules(rule)[0]).toMatchObject({ value: name, policy, enabled: true });
      }
    }
    const updater = 'D:/Программы, Team/Update.exe';
    for (const command of [
      '"D:\\Программы, Team\\Update.exe" --processStart "App.exe Team\\Discord.exe"',
      'D:\\Программы, Team\\Update.exe --processStart "D:\\App.exe Team\\Discord.exe"',
      'D:\\Программы, Team\\Update.exe /processStart Discord.exe',
      'D:\\Программы, Team\\Update.exe --processStart Discord.exe',
      'D:\\Программы, Team\\Update.exe --profile "My App"',
      'D:\\Программы, Team\\Update.exe --flag=D:/foo/x.exe',
      'D:\\Программы, Team\\Update.exe /switch',
      'D:\\Программы, Team\\Update.exe "D:\\My App\\Discord.exe"',
      'D:\\Программы, Team\\Update.exe "My App\\Discord.exe"',
    ]) {
      const first = insertRule([], 'app', command, 'VPN', 'exact');
      expect(first[0].value).toBe(updater);
      expect(normalizeStoredRules(first)).toEqual(first);
      expect(rulesOverlap(first[0], { kind: 'app', value: 'D:/Other/Update.exe' })).toBe(false);
      expect(() => insertRule(first, 'app', 'Update.exe', 'DIRECT', 'broad')).toThrow('RULE_CONFLICT');
    }
  });
  it('retains the image below an executable-looking directory after save and reload', () => {
    for (const path of ['D:/Tools.exe Team/Discord.exe', 'D:/Tools.exe - Service/Discord.exe']) {
      for (const input of [path, '"' + path.replace(/\//g, '\\') + '" --profile "My App"']) {
        const rules = insertRule([], 'app', input, 'DIRECT', 'image');
        expect(rules[0].value).toBe(path);
        expect(normalizeStoredRules(JSON.parse(JSON.stringify(rules)))).toEqual(rules);
        expect(rulesOverlap(rules[0], { kind: 'app', value: 'D:/Tools.exe' })).toBe(false);
      }
    }
  });
  it('rejects ambiguous executable boundaries and retains the disabled DIRECT original', () => {
    const limit = 'D:/' + 'a.exe '.repeat(168) + 'x/Discord.exe';
    expect(limit).toHaveLength(1024);
    expect(normalizeRuleValue('app', limit)).toBe(limit);
    for (const value of [
      'D:/Tools.exe Team/updater.node', 'D:/Tools.exe /sub/Discord.exe', 'D:\\Tools.exe \\sub\\Discord.exe',
      '"D:/Tools.exe /sub/Discord.exe" --flag', '"D:/Tools.exe --profile Other/Discord.exe"',
      limit.replace('D:/', 'D:/x'),
    ]) {
      expect(() => normalizeRuleValue('app', value)).toThrow('RULE_INVALID');
      const [saved] = normalizeStoredRules([{ kind: 'app', value, policy: 'DIRECT', enabled: true, schemaVersion: 2 }]);
      expect(saved).toMatchObject({ value, policy: 'DIRECT', enabled: false, invalidReason: 'RULE_INVALID' });
    }
  });
  it('ignores command arguments and rejects folder/wildcard/relative/injected rules', () => {
    expect(normalizeRuleValue('app', '"C:\\Program Files\\A\\a.exe" --flag')).toBe('C:/Program Files/A/a.exe');
    for (const v of ['C:/A/', '*.exe', '../app.exe', 'app.exe\nanything', 'C:/A/../app.exe', 'self/']) expect(() => normalizeRuleValue('app', v)).toThrow();
    expect(() => normalizeRuleValue('service', "Svc'; Stop-Process xray")).toThrow();
  });
  it('blocks conflicting, corrupt or oversized stored intent rather than dropping DIRECT rules', () => {
    const conflicted = normalizeStoredRules([{kind:'app',value:'a.exe',enabled:true},{kind:'app',value:'A.EXE',enabled:true,policy:'DIRECT',schemaVersion:2}]);
    expect(conflicted).toHaveLength(2);
    expect(conflicted[1]).toMatchObject({value:'A.EXE',enabled:false,policy:'DIRECT',invalidReason:'RULE_CONFLICT'});
    for (const stored of [Array.from({length:300},(_,i)=>({kind:'app',value:`a${i}.exe`,enabled:true})), [{kind:'app',value:'a.exe',enabled:true,policy:'NEVER'}], [{kind:'app',value:'../a.exe',enabled:true,policy:'DIRECT'}]]) {
      const blocked = normalizeStoredRules(stored);
      expect(blocked[0].enabled).toBe(false);
      expect(blocked[0].invalidReason).toBeTruthy();
      expect(blocked.every(rule => !rule.enabled)).toBe(true);
      expect(blocked[0].value).toBe(stored[0].value);
    }
    expect(rulesOverlap({kind:'service',value:'ServiceA'},{kind:'app',value:'ServiceA.exe'})).toBe(false);
  });
});
