"""Synthetic-only test. Does not read or transmit any local report files."""
import asyncio
import base64
import json
import time
import os
import struct
import zlib
from vertex_client import VertexClient, model_for, embedding_model, embed_texts, rag_complete


def check_model(stage):
    model = model_for(stage)
    start = time.perf_counter()
    result = VertexClient().chat.completions.create(
        model=model, messages=[{'role':'system','content':'Return only a JSON object with keys priority and business_impact.'},
            {'role':'user','content':'Synthetic scenario: SQL injection in an internet-facing production payment service. Explain possible impact without claiming actual loss.'}], max_tokens=1024)
    choice = result.choices[0]
    assert choice.finish_reason == 'stop', 'Incomplete response'
    data = json.loads(choice.message.content)
    assert isinstance(data,dict) and all(k in data for k in ('priority','business_impact')), 'Missing fields'
    print(f'[PASS] {model}: {time.perf_counter()-start:.2f}s | {json.dumps(data,ensure_ascii=True)}', flush=True)


def png():
    # Generate a solid blue 128x128 PNG without depending on Pillow.
    def chunk(t, data):
        return struct.pack('>I',len(data))+t+data+struct.pack('>I',zlib.crc32(t+data)&0xffffffff)
    header = struct.pack('>IIBBBBB',128,128,8,2,0,0,0)
    raw = (b'\x00'+bytes((0,0,255))*128)*128
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',header)+chunk(b'IDAT',zlib.compress(raw))+chunk(b'IEND',b'')


if __name__ == '__main__':
    print('Synthetic test only; no report files are read.',flush=True)
    check_model('default')
    check_model('priority')
    start=time.perf_counter()
    vectors=embed_texts(['Synthetic SQL injection finding','Synthetic security configuration finding'])
    assert len(vectors)==2 and all(len(v)==768 for v in vectors)
    print(f'[PASS] {embedding_model()}: 2 x 768 vectors | {time.perf_counter()-start:.2f}s',flush=True)
    start=time.perf_counter()
    text=asyncio.run(rag_complete(model_for(),'',messages=[{'role':'user','content':[{'type':'text','text':'What color is this image? Answer in one word.'},{'type':'image_url','image_url':{'url':'data:image/png;base64,'+base64.b64encode(png()).decode()}}]}],max_tokens=256))
    assert 'blue' in text.lower(), f'Unexpected synthetic image response: {text!r}'
    print(f'[PASS] Vertex vision: {time.perf_counter()-start:.2f}s | {text}',flush=True)
    print('ALL SYNTHETIC ADAPTER TESTS PASSED',flush=True)
