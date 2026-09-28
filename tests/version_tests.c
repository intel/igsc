/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2019-2026 Intel Corporation
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "test_strdup.h"

#include <metee.h>

#include "igsc_system.h"
#include "igsc_lib.h"
#include "igsc_heci.h"
#include "igsc_internal.h"
#include "dev_info_mock.c"

typedef void (*respons_genartor_f)(struct gsc_fwu_heci_version_resp *);


int driver_working_buffer_alloc(struct igsc_lib_ctx *lib_ctx);
void driver_working_buffer_free(struct igsc_lib_ctx *lib_ctx);
int gsc_driver_init(struct igsc_lib_ctx *lib_ctx, const GUID *guid)
{
    int status;

    (void)guid;

    lib_ctx->driver_handle.maxMsgLen = 2048;
    lib_ctx->driver_handle.protcolVer = 1;

    status = driver_working_buffer_alloc(lib_ctx);
    if (status != IGSC_SUCCESS)
    {
        return status;
    }

    lib_ctx->driver_init_called = true;

    return status;
}

void gsc_driver_deinit(struct igsc_lib_ctx *lib_ctx)
{
    if (!lib_ctx->driver_init_called)
    {
        return;
    }

    driver_working_buffer_free(lib_ctx);

    lib_ctx->driver_init_called = false;
}

static int group_setup(void **state)
{
    struct igsc_device_handle *handle;

    *state = malloc(sizeof(*handle));
    if (*state == NULL)
    {
        return -1;
    }

    handle = *state;

    igsc_device_init_by_device(handle, "/dev/mei0");

    return 0;
}

static int group_teardown(void **state)
{
    struct igsc_device_handle *handle = *state;

    igsc_device_close(handle);

    free(*state);
    return 0;
}

struct igsc_fw_version fw_version = {
    .project = {0, 0, 0, 0},
    .hotfix  = 0,
    .build   = 0,
};

struct igsc_oprom_version oprom_version = {
    0, 0, 0, 0, 0, 0, 0, 0
};

#define FW_RESPONSE_SIZE \
    (sizeof(struct gsc_fwu_heci_version_resp) + sizeof(struct igsc_fw_version))
#define OPROM_RESPONSE_SIZE  \
    (sizeof(struct gsc_fwu_heci_version_resp) + sizeof(struct igsc_oprom_version))

static int create_response(struct gsc_fwu_heci_version_req *req,
                           struct gsc_fwu_heci_version_resp *resp,
                           void **version)
{
    resp->response.header = req->header;
    resp->response.header.is_response = 1;
    resp->response.status = GSC_FWU_STATUS_SUCCESS;
    resp->response.reserved = 0;
    resp->partition = req->partition;

    if (resp->partition == GSC_FWU_HECI_PART_VERSION_GFX_FW)
    {
        resp->version_length = sizeof(fw_version);
        *version = &fw_version;
    }
    else if (resp->partition == GSC_FWU_HECI_PART_VERSION_OPROM_DATA ||
             resp->partition == GSC_FWU_HECI_PART_VERSION_OPROM_CODE )
    {
        resp->version_length = sizeof(oprom_version);
        *version = &oprom_version;
    }
    else
    {
        return -1;
    }

    return IGSC_SUCCESS;
}

int gsc_tee_command(struct igsc_lib_ctx *lib_ctx,
                    void *req_buf, size_t request_len,
                    void *resp_buf, size_t buf_size,
                    size_t *response_len)
{

    int ret;
    respons_genartor_f update_resp = mock_type(respons_genartor_f);
    int status = mock_type(int);
    int resp_len = mock_type(int);

    struct gsc_fwu_heci_version_req *req = req_buf;
    struct gsc_fwu_heci_version_resp resp;
    void *version;

    ret = create_response(req, &resp, &version);
    update_resp(&resp);

    if (ret != IGSC_SUCCESS)
    {
        return -1;
    }

    memcpy(resp_buf, &resp, sizeof(resp));
    memcpy(resp_buf + sizeof(resp), version, resp.version_length);

    *response_len = resp_len;

    return status;
}

void good_response(struct gsc_fwu_heci_version_resp *resp)
{
    (void)resp;
}

void bad_size(struct gsc_fwu_heci_version_resp *resp)
{
    resp->response.status = GSC_FWU_STATUS_SIZE_ERROR;
}

void bad_command_id(struct gsc_fwu_heci_version_resp *resp)
{
    resp->response.header.command_id = 0;
}

void bad_is_response(struct gsc_fwu_heci_version_resp *resp)
{
    resp->response.header.is_response = 0;
}

void bad_version_length(struct gsc_fwu_heci_version_resp *resp)
{
    resp->version_length = 0;
}

void bad_reserved(struct gsc_fwu_heci_version_resp *resp)
{
    resp->response.reserved = 1;
}

void bad_status(struct gsc_fwu_heci_version_resp *resp)
{
    resp->response.status = GSC_FWU_STATUS_FAILURE;
}

void bad_oprom_signature(struct gsc_fwu_heci_version_resp *resp)
{
    resp->response.status = GSC_FWU_STATUS_UPDATE_OPROM_INVALID_STRUCTURE;
}

void status_oprom_section_not_exist(struct gsc_fwu_heci_version_resp *resp)
{
    resp->response.status = GSC_FWU_STATUS_UPDATE_OPROM_SECTION_NOT_EXIST;
}

void bad_heci_message(struct gsc_fwu_heci_version_resp *resp)
{
    resp->response.status = GSC_FWU_STATUS_INVALID_COMMAND;
}

void bad_command_param(struct gsc_fwu_heci_version_resp *resp)
{
    resp->response.status = GSC_FWU_STATUS_INVALID_PARAMS;
}

void bad_partition(struct gsc_fwu_heci_version_resp *resp)
{
    if (resp->partition == GSC_FWU_HECI_PART_VERSION_GFX_FW)
    {
        resp->partition = GSC_FWU_HECI_PART_VERSION_OPROM_DATA;
    }
    else if (resp->partition == GSC_FWU_HECI_PART_VERSION_OPROM_DATA ||
             resp->partition == GSC_FWU_HECI_PART_VERSION_OPROM_CODE )
    {
        resp->partition = GSC_FWU_HECI_PART_VERSION_GFX_FW;
    }
}

static void test_fw_version_good(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_fw_version version;

    will_return(gsc_tee_command, &good_response);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret == IGSC_SUCCESS);
}

static void test_fw_version_null_handle(void **state)
{
    int ret;

    struct igsc_device_handle *handle = NULL;
    struct igsc_fw_version version;

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_fw_version_null_version(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;

    ret = igsc_device_fw_version(handle, NULL);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_fw_version_null_ctx(void **state)
{
    int ret;

    struct igsc_device_handle *handle = malloc(sizeof(struct igsc_device_handle));
    struct igsc_fw_version version;

    handle->ctx = NULL;

    ret = igsc_device_fw_version(handle, &version);
    free(handle);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_fw_version_bad_response_size(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_fw_version version;

    will_return(gsc_tee_command, &bad_size);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_fw_version_bad_command_id(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_fw_version version;

    will_return(gsc_tee_command, &bad_command_id);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret != IGSC_SUCCESS);
}


static void test_fw_version_bad_response_is_response(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_fw_version version;

    will_return(gsc_tee_command, &bad_is_response);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_fw_version_bad_version_length(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_fw_version version;

    will_return(gsc_tee_command, &bad_version_length);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_fw_version_bad_reserved(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_fw_version version;

    will_return(gsc_tee_command, &bad_reserved);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_fw_version_bad_partition(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_fw_version version;

    will_return(gsc_tee_command, &bad_partition);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_fw_version_bad_status(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_fw_version version;

    will_return(gsc_tee_command, &bad_status);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_fw_version_bad_response_length(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_fw_version version;

    will_return(gsc_tee_command, &good_response);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, sizeof(struct gsc_fwu_heci_version_resp));

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_fw_version_bad_oprom_signature(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_fw_version version;

    will_return(gsc_tee_command, &bad_oprom_signature);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_fw_version_status_oprom_section_not_exist(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_fw_version version;

    will_return(gsc_tee_command, &status_oprom_section_not_exist);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_fw_version_bad_heci_message(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_fw_version version;

    will_return(gsc_tee_command, &bad_heci_message);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_fw_version_bad_command_param(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_fw_version version;

    will_return(gsc_tee_command, &bad_command_param);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_version(handle, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_data_version_good(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &good_response);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret == IGSC_SUCCESS);
}


static void test_oprom_data_version_null_handle(void **state)
{
    int ret;

    struct igsc_device_handle *handle = NULL;
    struct igsc_oprom_version version;

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_data_version_null_version(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, NULL);

    assert_true(ret != IGSC_SUCCESS);
}


static void test_oprom_data_bad_response_size(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_size);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_data_bad_command_id(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_command_id);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_data_bad_response_is_response(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_is_response);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_data_bad_version_length(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_version_length);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_data_bad_reserved(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_reserved);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_data_bad_partition(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_partition);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_data_bad_status(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_status);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_data_bad_response_length(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &good_response);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, sizeof(struct gsc_fwu_heci_version_resp));

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_data_bad_oprom_signature(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_oprom_signature);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_data_status_oprom_section_not_exist(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &status_oprom_section_not_exist);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_data_bad_heci_message(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_heci_message);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_data_bad_command_param(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_command_param);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_DATA, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_code_version_good(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &good_response);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret == IGSC_SUCCESS);
}

static void test_oprom_code_version_null_handle(void **state)
{
    int ret;

    struct igsc_device_handle *handle = NULL;
    struct igsc_oprom_version version;

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_code_version_null_version(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, NULL);

    assert_true(ret != IGSC_SUCCESS);
}


static void test_oprom_code_bad_response_size(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_size);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_code_bad_command_id(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_command_id);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_code_bad_response_is_response(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_is_response);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_code_bad_version_length(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_version_length);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_code_bad_reserved(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_reserved);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret != IGSC_SUCCESS);

}

static void test_oprom_code_bad_partition(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_partition);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_code_bad_status(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_status);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_code_bad_response_length(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &good_response);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, sizeof(struct gsc_fwu_heci_version_resp));

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_code_bad_oprom_signature(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_oprom_signature);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_code_status_oprom_section_not_exist(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &status_oprom_section_not_exist);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret != IGSC_SUCCESS);

}
static void test_oprom_code_bad_heci_message(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_heci_message);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_code_bad_command_param(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    will_return(gsc_tee_command, &bad_command_param);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, OPROM_RESPONSE_SIZE);

    ret = igsc_device_oprom_version(handle, IGSC_OPROM_CODE, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_oprom_version_bad_type(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    struct igsc_oprom_version version;

    ret = igsc_device_oprom_version(handle, 0, &version);

    assert_true(ret != IGSC_SUCCESS);
}


static void test_image_fw_version_empty_buffer(void **state)
{
    struct igsc_fw_version version;
    struct gsc_fwu_fpt_img *fpt = NULL;
    uint32_t buffer_len;
    int ret;

    buffer_len = 1;

    ret = igsc_image_fw_version((uint8_t *)fpt, buffer_len, &version);

    assert_true(ret != IGSC_SUCCESS);
}

static void test_image_fw_version_null_version(void **state)
{
    struct igsc_fw_version version;
    struct gsc_fwu_fpt_img *fpt = (struct gsc_fwu_fpt_img *) malloc(sizeof(struct gsc_fwu_fpt_img));
    uint32_t buffer_len;
    int ret;

    buffer_len = 1;

    ret = igsc_image_fw_version((uint8_t *)fpt, buffer_len, NULL);

    free(fpt);
    assert_true(ret != IGSC_SUCCESS);
}

static void test_image_fw_version_zero_length(void **state)
{
    struct igsc_fw_version version;
    struct gsc_fwu_fpt_img *fpt =(struct gsc_fwu_fpt_img *) malloc(sizeof(struct gsc_fwu_fpt_img));
    uint32_t buffer_len;
    int ret;

    buffer_len = 0;

    ret = igsc_image_fw_version((uint8_t *)fpt, buffer_len, &version);

    free(fpt);
    assert_true(ret != IGSC_SUCCESS);
}

static void test_image_fw_version_info_entry_too_short(void** state)
{
    struct igsc_fw_version version;
    struct gsc_fwu_fpt_img* fpt;
    uint32_t fpt_size;
    uint32_t info_length;
    uint32_t buffer_len;
    int ret;

    (void)state;

    fpt_size = sizeof(struct gsc_fwu_fpt_header) + 2 * sizeof(struct gsc_fwu_fpt_entry);
    info_length = sizeof(struct gsc_fwu_heci_image_metadata) - 1;
    buffer_len = fpt_size + info_length;

    fpt = calloc(1, buffer_len);

    fpt->header.header_marker = FPT_HEADER_MARKER;
    fpt->header.num_of_entries = 2;
    fpt->header.header_version = FPT_HEADER_VERSION;
    fpt->header.entry_version = FPT_ENTRY_VERSION;
    fpt->header.header_length = FPT_HEADER_LENGTH;

    fpt->entry[0].partition_name = INFO_HEADER_MARKER;
    fpt->entry[0].offset = fpt_size;
    fpt->entry[0].length = info_length;

    fpt->entry[1].partition_name = FWIM_HEADER_MARKER;
    fpt->entry[1].offset = buffer_len;
    fpt->entry[1].length = 0;

    ret = igsc_image_fw_version((uint8_t*)fpt, buffer_len, &version);

    free(fpt);
    assert_int_equal(ret, IGSC_ERROR_BAD_IMAGE);
}

static void test_igsc_library_version_positive(void **state)
{
    uint32_t major = IGSC_LIBRARY_VERSION_MAJOR + 1;
    uint32_t minor = IGSC_LIBRARY_VERSION_MINOR + 1;
    uint32_t patch = IGSC_LIBRARY_VERSION_PATCH + 1;
    uint32_t build = IGSC_LIBRARY_VERSION_BUILD + 1;

    (void)state;

    igsc_library_version(&major, &minor, &patch, &build);
    assert_int_equal(major, IGSC_LIBRARY_VERSION_MAJOR);
    assert_int_equal(minor, IGSC_LIBRARY_VERSION_MINOR);
    assert_int_equal(patch, IGSC_LIBRARY_VERSION_PATCH);
    assert_int_equal(build, IGSC_LIBRARY_VERSION_BUILD);
}

static void test_igsc_library_version_nulls(void **state)
{
    uint32_t v;

    (void)state;

    igsc_library_version(NULL, NULL, NULL, NULL);

    v = IGSC_LIBRARY_VERSION_MAJOR + 1;
    igsc_library_version(&v, NULL, NULL, NULL);
    assert_int_equal(v, IGSC_LIBRARY_VERSION_MAJOR);

    v = IGSC_LIBRARY_VERSION_MINOR + 1;
    igsc_library_version(NULL, &v, NULL, NULL);
    assert_int_equal(v, IGSC_LIBRARY_VERSION_MINOR);

    v = IGSC_LIBRARY_VERSION_PATCH + 1;
    igsc_library_version(NULL, NULL, &v, NULL);
    assert_int_equal(v, IGSC_LIBRARY_VERSION_PATCH);

    v = IGSC_LIBRARY_VERSION_BUILD + 1;
    igsc_library_version(NULL, NULL, NULL, &v);
    assert_int_equal(v, IGSC_LIBRARY_VERSION_BUILD);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_fw_version_good),
        cmocka_unit_test(test_fw_version_null_handle),
        cmocka_unit_test(test_fw_version_null_version),
        cmocka_unit_test(test_fw_version_null_ctx),
        cmocka_unit_test(test_fw_version_bad_response_size),
        cmocka_unit_test(test_fw_version_bad_command_id),
        cmocka_unit_test(test_fw_version_bad_response_is_response),
        cmocka_unit_test(test_fw_version_bad_version_length),
        cmocka_unit_test(test_fw_version_bad_reserved),
        cmocka_unit_test(test_fw_version_bad_partition),
        cmocka_unit_test(test_fw_version_bad_response_length),
        cmocka_unit_test(test_fw_version_bad_status),
        cmocka_unit_test(test_fw_version_bad_oprom_signature),
        cmocka_unit_test(test_fw_version_status_oprom_section_not_exist),
        cmocka_unit_test(test_fw_version_bad_heci_message),
        cmocka_unit_test(test_fw_version_bad_command_param),
        cmocka_unit_test(test_oprom_data_version_good),
        cmocka_unit_test(test_oprom_data_version_null_handle),
        cmocka_unit_test(test_oprom_data_version_null_version),
        cmocka_unit_test(test_oprom_data_bad_response_size),
        cmocka_unit_test(test_oprom_data_bad_command_id),
        cmocka_unit_test(test_oprom_data_bad_response_is_response),
        cmocka_unit_test(test_oprom_data_bad_version_length),
        cmocka_unit_test(test_oprom_data_bad_reserved),
        cmocka_unit_test(test_oprom_data_bad_partition),
        cmocka_unit_test(test_oprom_data_bad_status),
        cmocka_unit_test(test_oprom_data_bad_response_length),
        cmocka_unit_test(test_oprom_data_bad_oprom_signature),
        cmocka_unit_test(test_oprom_data_status_oprom_section_not_exist),
        cmocka_unit_test(test_oprom_data_bad_heci_message),
        cmocka_unit_test(test_oprom_data_bad_command_param),
        cmocka_unit_test(test_oprom_code_version_good),
        cmocka_unit_test(test_oprom_code_version_null_handle),
        cmocka_unit_test(test_oprom_code_version_null_version),
        cmocka_unit_test(test_oprom_code_bad_response_size),
        cmocka_unit_test(test_oprom_code_bad_command_id),
        cmocka_unit_test(test_oprom_code_bad_response_is_response),
        cmocka_unit_test(test_oprom_code_bad_version_length),
        cmocka_unit_test(test_oprom_code_bad_reserved),
        cmocka_unit_test(test_oprom_code_bad_partition),
        cmocka_unit_test(test_oprom_code_bad_status),
        cmocka_unit_test(test_oprom_code_bad_response_length),
        cmocka_unit_test(test_oprom_code_bad_oprom_signature),
        cmocka_unit_test(test_oprom_code_status_oprom_section_not_exist),
        cmocka_unit_test(test_oprom_code_bad_heci_message),
        cmocka_unit_test(test_oprom_code_bad_command_param),
        cmocka_unit_test(test_oprom_version_bad_type),
        cmocka_unit_test(test_image_fw_version_empty_buffer),
        cmocka_unit_test(test_image_fw_version_null_version),
        cmocka_unit_test(test_image_fw_version_zero_length),
        cmocka_unit_test(test_image_fw_version_info_entry_too_short),
        cmocka_unit_test(test_igsc_library_version_positive),
        cmocka_unit_test(test_igsc_library_version_nulls),
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
