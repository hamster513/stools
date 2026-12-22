export type Row = Record<string, string>
export type Artifact = { name: string; text: string; bytes: Uint8Array }
export type Report = { rows: Row[]; notes?: string[]; summary?: string; text?: string }
export type Utility = {
  id: string
  title: string
  hint: string
  example?: string
  binary?: boolean
  multiple?: boolean
  run: (files: Artifact[]) => Report | Promise<Report>
}
