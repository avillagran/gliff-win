// AVC444 split compute shader for Direct3D 11 (exact port of gliff-vk/shaders/split.comp).
// One BGRA texture -> main NV12 (Y + even-position chroma) and aux NV12 (the dropped chroma).
// BT.709 limited range, matching gliff-proto::color and gliff-proto::chroma::split_yuv444 exactly.

cbuffer SplitParams : register(b0) {
    int width;
    int height;
    int has_aux;
    int _pad;
};

Texture2D<float4> src : register(t0);
SamplerState linear_sampler : register(s0);

RWTexture2D<unorm float>  main_y  : register(u0);
RWTexture2D<unorm float2> main_uv : register(u1);
RWTexture2D<unorm float>  aux_y   : register(u2);
RWTexture2D<unorm float2> aux_uv  : register(u3);

float luma(float3 c)     { return (16.0  + 0.1826 * c.r + 0.6142 * c.g + 0.0620 * c.b) / 255.0; }
float chroma_u(float3 c) { return (128.0 - 0.1006 * c.r - 0.3386 * c.g + 0.4392 * c.b) / 255.0; }
float chroma_v(float3 c) { return (128.0 + 0.4392 * c.r - 0.3989 * c.g - 0.0403 * c.b) / 255.0; }

float3 load_px(int x, int y, uint src_w, uint src_h, bool exact) {
    if (exact) {
        return src.Load(int3(clamp(x, 0, (int)src_w - 1), clamp(y, 0, (int)src_h - 1), 0)).rgb * 255.0;
    }
    float2 uv = (float2(clamp(x, 0, width - 1), clamp(y, 0, height - 1)) + 0.5) / float2(width, height);
    // Match split.comp: crop odd source dimensions to even before sampling.
    uint even_w = src_w & ~1u;
    uint even_h = src_h & ~1u;
    uv *= float2(even_w, even_h) / float2(src_w, src_h);
    // D3D11 DXGI_FORMAT_B8G8R8A8_UNORM already swizzles .rgb to (R, G, B).
    return src.SampleLevel(linear_sampler, uv, 0).rgb * 255.0;
}

[numthreads(16, 16, 1)]
void main(uint3 tid : SV_DispatchThreadID) {
    int bx = (int)tid.x;
    int by = (int)tid.y;
    int x = 2 * bx;
    int y = 2 * by;
    if (x >= width || y >= height) {
        return;
    }

    uint src_w, src_h;
    src.GetDimensions(src_w, src_h);
    bool exact = (src_w == (uint)width && src_h == (uint)height);

    float3 c00 = load_px(x, y, src_w, src_h, exact);
    float3 c10 = load_px(x + 1, y, src_w, src_h, exact);
    float3 c01 = load_px(x, y + 1, src_w, src_h, exact);
    float3 c11 = load_px(x + 1, y + 1, src_w, src_h, exact);

    main_y[int2(x, y)]         = luma(c00);
    main_y[int2(x + 1, y)]     = luma(c10);
    main_y[int2(x, y + 1)]     = luma(c01);
    main_y[int2(x + 1, y + 1)] = luma(c11);
    main_uv[int2(bx, by)]      = float2(chroma_u(c00), chroma_v(c00));

    if (has_aux == 0) {
        return;
    }

    aux_uv[int2(bx, by)] = float2(chroma_u(c10), chroma_v(c10));
    int half_h = height / 2;
    aux_y[int2(x, by)]              = chroma_u(c01);
    aux_y[int2(x + 1, by)]          = chroma_u(c11);
    aux_y[int2(x, half_h + by)]     = chroma_v(c01);
    aux_y[int2(x + 1, half_h + by)] = chroma_v(c11);
}
