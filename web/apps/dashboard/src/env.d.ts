interface ImportMetaEnv {
  readonly VITE_PQCSCAN_DATA_MODE?: "fixtures" | "same-origin";
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
