export const MAX_WEB_FRAME: number;

export interface WebCarrier {
  onFrame(cb: (frame: Uint8Array) => void): void;
  onClose(cb: () => void): void;
  send(bytes: Uint8Array): void;
  close(): void;
}

export class WebSocketCarrier implements WebCarrier {
  constructor(ws: WebSocket);
  static connect(url: string, WebSocketCtor?: typeof WebSocket, timeoutMs?: number): Promise<WebSocketCarrier>;
  onFrame(cb: (frame: Uint8Array) => void): void;
  onClose(cb: () => void): void;
  send(bytes: Uint8Array): void;
  close(): void;
}

export class WebRtcDataChannelCarrier implements WebCarrier {
  constructor(dataChannel: RTCDataChannel, peerConnection?: RTCPeerConnection | null);
  onFrame(cb: (frame: Uint8Array) => void): void;
  onClose(cb: () => void): void;
  send(bytes: Uint8Array): void;
  close(): void;
}

export interface VeryLinkWebSessionOptions {
  carrier: WebCarrier;
  initiator: boolean;
  staticPriv: Uint8Array;
  psk?: Uint8Array | null;
  expectedPeerPubHex?: string | null;
  prologue?: Uint8Array;
  handshakeTimeoutMs?: number;
  allowUnauthenticatedPeer?: boolean;
  cCoreKeyOrder?: boolean;
}

export interface VeryLinkWebMessage {
  lane: number;
  msgType: number;
  payload: Uint8Array;
}

export class VeryLinkWebSession {
  constructor(opts: VeryLinkWebSessionOptions);
  readonly localPublicKeyHex: string;
  readonly remotePublicKeyHex: string | null;
  onMessage(cb: (msg: VeryLinkWebMessage) => void): void;
  onClose(cb: () => void): void;
  connect(): Promise<VeryLinkWebSession>;
  send(lane: number, msgType: number, payload: Uint8Array): void;
  close(): void;
}
