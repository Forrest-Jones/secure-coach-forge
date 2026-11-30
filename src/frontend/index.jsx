import React, { useEffect, useState } from 'react';
import ForgeReconciler, { Box, Button, Heading, Inline, Link, List, ListItem, Lozenge, SectionMessage, Spinner, Stack, Text } from '@forge/react';
import { invoke } from '@forge/bridge';

const tone = { High: 'removed', Medium: 'moved', Low: 'success', Unknown: 'default' };

const App = () => {
  const [data, setData] = useState(null);
  const [posted, setPosted] = useState(null);
  useEffect(() => { invoke('triage').then(setData); }, []);
  if (!data) return <Spinner label="Reading issue" />;
  if (!data.ok) return <SectionMessage appearance="error"><Text>{data.reason}</Text></SectionMessage>;
  if (data.vulnClass === 'unknown') return <SectionMessage appearance="information"><Text>{data.note}</Text></SectionMessage>;
  return (
    <Stack space="space.200">
      <Inline space="space.100" alignBlock="center">
        <Heading as="h3">{data.name}</Heading>
        <Lozenge appearance={tone[data.severityHint]}>{`${data.severityHint} (hint)`}</Lozenge>
      </Inline>
      <Text>{`${data.owasp} · ${data.cwe} · evidence: ${data.evidence.join(', ')}`}</Text>
      <Heading as="h4">Fix checklist</Heading>
      <List type="unordered">{data.checklist.map((c) => <ListItem key={c}><Text>{c}</Text></ListItem>)}</List>
      <Heading as="h4">Practice the fix (legal labs)</Heading>
      <List type="unordered">{data.labs.map((l) => <ListItem key={l.url}><Link href={l.url} openNewTab>{l.title}</Link></ListItem>)}</List>
      <Box>
        <Button appearance="primary" isDisabled={!!posted} onClick={() => invoke('addChecklist').then(setPosted)}>Add checklist as a comment</Button>
      </Box>
      {posted && <SectionMessage appearance={posted.ok ? 'success' : 'error'}><Text>{posted.ok ? 'Checklist added to the issue.' : posted.reason}</Text></SectionMessage>}
      <Text>{data.note}</Text>
    </Stack>
  );
};

ForgeReconciler.render(<React.StrictMode><App /></React.StrictMode>);
