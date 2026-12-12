export class MaintenanceCpuAnalyzer {
  readonly id='cpu';
  readonly version='1';
  async analyze() {
    const end=Date.now()+750;
    while(Date.now()<end) { /* synthetic CPU work */ }
    return { analyzer:'cpu', durationMs:0, findings:[] };
  }
}
